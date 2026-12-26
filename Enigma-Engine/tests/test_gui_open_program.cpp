// Opens programs in MainWindow (offscreen, no display needed) in each way that
// hands them to DecompInterface::openProgram(): a binary, a project, a commit, a
// branch and an imported Ghidra database. The GUI schedules the analysis on a
// worker thread; openProgram() must not run it before, on the GUI thread.
// The programs are unanalyzed snapshots, which openProgram() analyzes by default.
#include <QApplication>
#include <QElapsedTimer>
#include <QFileDialog>
#include <QInputDialog>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <streambuf>
#include <string>
#include <thread>

#include "ConsoleWidget.h"
#include "MainWindow.h"
#include <ghidra/BinaryLoader.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/storage/BranchManager.h>
#include <ghidra/storage/CommitManager.h>
#include <ghidra/storage/EventLog.h>
#include <ghidra/storage/Repository.h>
#include <ghidra/storage/WorkingSnapshot.h>

static int passed = 0, total = 0;
#define TEST(n, x) do { total++; if(x){std::cout<<"[PASS] "<<n<<"\n"<<std::flush;passed++;} \
  else{std::cout<<"[FAIL] "<<n<<"\n"<<std::flush;} } while(0)

// AutoAnalysisManager announces every analyzer on std::cerr: count them by thread.
class AnalyzerSpy : public std::streambuf {
public:
    AnalyzerSpy() : gui_(std::this_thread::get_id()), previous_(std::cerr.rdbuf(this)) {}
    ~AnalyzerSpy() override { std::cerr.rdbuf(previous_); }
    int onGui = 0, onWorker = 0;

protected:
    int overflow(int c) override {
        char ch = static_cast<char>(c);
        xsputn(&ch, 1);
        return c;
    }
    std::streamsize xsputn(const char* text, std::streamsize size) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (std::string(text, static_cast<size_t>(size)).find("starting analyzer") != std::string::npos)
            ++(std::this_thread::get_id() == gui_ ? onGui : onWorker);
        return size;
    }

private:
    std::mutex mutex_;
    std::thread::id gui_;
    std::streambuf* previous_;
};

// Answers the modal dialogs that MainWindow opens.
struct Answers {
    QString path, item;
    QString error;  // text of an unexpected message box
    QTimer timer;

    Answers() {
        QObject::connect(&timer, &QTimer::timeout, [this] { answer(); });
        timer.start(20);
    }
    void answer() {
        QWidget* dialog = QApplication::activeModalWidget();
        if (auto* files = qobject_cast<QFileDialog*>(dialog)) {
            // The name as typed: selectFile() depends on how far the directory listing is.
            files->findChild<QLineEdit*>("fileNameEdit")->setText(path);
            // Queued: a message box raised by accept() needs this timer, which does not nest.
            QMetaObject::invokeMethod(files, "accept", Qt::QueuedConnection);
        } else if (auto* input = qobject_cast<QInputDialog*>(dialog)) {
            for (const QString& choice : input->comboBoxItems())
                if (choice.contains(item)) input->setTextValue(choice);
            input->accept();
        } else if (auto* box = qobject_cast<QMessageBox*>(dialog)) {
            if (QAbstractButton* yes = box->button(QMessageBox::Yes)) yes->click();
            else {
                error = box->text();
                box->accept();
            }
        }
    }
};

#ifdef ENIGMA_WRAP_OPEN_PROGRAM
// The linker sends every call of DecompInterface::openProgram() here (--wrap), which
// shows what the call site asks for even if the program needs no analysis.
static int opened = 0, askedToAnalyze = 0;
extern "C" bool __real__ZN6ghidra15DecompInterface11openProgramEPNS_7ProgramEb(
    ghidra::DecompInterface* self, ghidra::Program* program, bool analyze);
extern "C" bool __wrap__ZN6ghidra15DecompInterface11openProgramEPNS_7ProgramEb(
    ghidra::DecompInterface* self, ghidra::Program* program, bool analyze) {
    if (QThread::currentThread() == qApp->thread()) {
        ++opened;
        askedToAnalyze += analyze;
    }
    return __real__ZN6ghidra15DecompInterface11openProgramEPNS_7ProgramEb(self, program, analyze);
}

// The same for WorkingSnapshot::save(): the call number `failingSave` fails.
static int failingSave = 0;
#define SAVE(prefix) prefix##_ZN6ghidra7storage15WorkingSnapshot4saveERKNS_9ProgramDBERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE
extern "C" bool SAVE(__real_)(const ghidra::ProgramDB& program, const std::string& path);
extern "C" bool SAVE(__wrap_)(const ghidra::ProgramDB& program, const std::string& path) {
    if (failingSave > 0 && --failingSave == 0) return false;
    return SAVE(__real_)(program, path);
}
#endif

static int logged(MainWindow& window, const QString& message) {
    int count = 0;
    for (QPlainTextEdit* text : window.findChild<ConsoleWidget*>()->findChildren<QPlainTextEdit*>())
        count += text->toPlainText().count(message);
    return count;
}

static int completed(MainWindow& window) { return logged(window, "+ Analysis completed."); }

static std::string content(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}

// `leave` replaces the open program, but a snapshot cannot be written: the user must
// be told, and the program, the branch and the previous snapshot must stay.
static void checkRefused(MainWindow& window, Answers& answers, const std::string& project, const std::string& what,
                         const QString& success, const std::function<void()>& leave,
                         const QString& message = "save working snapshot") {
    const std::string snapshot = ghidra::storage::Repository::getWorkingSnapshotPath(project);
    const std::string branch = ghidra::storage::BranchManager::getCurrentBranch(project);
    const QString title = window.windowTitle();
    const std::string before = content(snapshot);
    const int succeeded = logged(window, success), analyzed = completed(window);
    answers.error.clear();
    leave();
    QElapsedTimer clock;
    clock.start();
    while (clock.elapsed() < 500 || (answers.error.isEmpty() && completed(window) == analyzed && clock.elapsed() < 60000))
        QApplication::processEvents(QEventLoop::AllEvents, 20);
    TEST(what + ": a message box reports it", answers.error.contains(message));
    TEST(what + ": no success is logged", logged(window, success) == succeeded);
    TEST(what + ": the program and the branch stay", window.windowTitle() == title && completed(window) == analyzed &&
         ghidra::storage::BranchManager::getCurrentBranch(project) == branch);
    TEST(what + ": a complete snapshot stays", !before.empty() && content(snapshot).size() >= before.size() / 2 &&
         ghidra::storage::WorkingSnapshot::load(snapshot) != nullptr);
}

// Runs `open` and waits for the analysis it schedules.
static void check(MainWindow& window, Answers& answers, const std::string& what, const std::function<void()>& open) {
    AnalyzerSpy spy;
    answers.error.clear();
    int before = completed(window);
#ifdef ENIGMA_WRAP_OPEN_PROGRAM
    opened = askedToAnalyze = 0;
#endif
    open();
    QElapsedTimer clock;
    clock.start();
    while (completed(window) == before && answers.error.isEmpty() && clock.elapsed() < 60000)
        QApplication::processEvents(QEventLoop::AllEvents, 20);
    if (!answers.error.isEmpty()) std::cout << "  message box: " << answers.error.toStdString() << "\n";
    std::cout << "  " << what << ": " << spy.onGui << " analyzers on the GUI thread, " << spy.onWorker
              << " on the worker\n";
    TEST(what + ": opened and analyzed", completed(window) == before + 1 && spy.onWorker > 0);
    TEST(what + ": nothing analyzed on the GUI thread", spy.onGui == 0);
#ifdef ENIGMA_WRAP_OPEN_PROGRAM
    TEST(what + ": the call site leaves the analysis to the worker", opened > 0 && askedToAnalyze == 0);
#endif
}

// A project whose working snapshot, commit and second branch hold an unanalyzed program.
static bool makeProject(const std::string& directory, const std::string& binary) {
    using namespace ghidra;
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program("onefunc.elf", nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    auto loader = createLoader();
    if (!loader->load(binary) || !loader->populateProgram(&program)) return false;
    if (!storage::Repository::create(directory, "onefunc.elf", binary, "", program.getLanguageID().toString(),
                                     program.getCompilerSpecID().toString(), loader->getImageBase()))
        return false;
    storage::EventLog log;
    std::string commit = storage::CommitManager::createCommit(directory, "", "unanalyzed", "test", "main", program, log);
    return !commit.empty() && storage::BranchManager::createBranch(directory, "second", commit) &&
           storage::WorkingSnapshot::save(program, storage::Repository::getWorkingSnapshotPath(directory));
}

int main(int argc, char** argv) {
    QTemporaryDir work(QDir::currentPath() + "/gui_open_XXXXXX");
    qputenv("QT_QPA_PLATFORM", "offscreen");
    qputenv("TMPDIR", work.path().toUtf8());  // MainWindow writes a debug log to the temporary directory
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv);

    const QString binary = QString(ENIGMA_TESTS_DIR) + "/data/onefunc.elf";
    const QString project = work.path() + "/project";
    TEST("project created", makeProject(project.toStdString(), binary.toStdString()));
    {
        MainWindow window;
        window.show();
        Answers answers;
        check(window, answers, "binary", [&] { window.loadBinary(binary); });
        answers.path = project;
        check(window, answers, "project", [&] { window.onOpenProject(); });
        check(window, answers, "commit", [&] { window.onCommitHistory(); });
        answers.item = "second";
        check(window, answers, "branch", [&] { window.onSwitchBranch(); });
        const std::string directory = project.toStdString();
        const auto history = [&] { answers.item = "unanalyzed"; window.onCommitHistory(); };
        const auto toMain = [&] { answers.item = "main"; window.onSwitchBranch(); };
        // A real failure to write: the temporary file is a directory.
        const std::string temporary = ghidra::storage::Repository::getWorkingSnapshotPath(directory) + ".tmp";
        std::filesystem::create_directory(temporary);
        checkRefused(window, answers, directory, "commit, unwritable", "Checked out commit", history);
        checkRefused(window, answers, directory, "branch, unwritable", "Switched to branch", toMain);
        std::filesystem::remove(temporary);
        // The snapshots can be written, the current branch cannot.
        const std::string meta = ghidra::storage::Repository::getProjectMetaPath(directory);
        const std::string working = ghidra::storage::Repository::getWorkingSnapshotPath(directory);
        std::filesystem::permissions(meta, std::filesystem::perms::owner_read);
        checkRefused(window, answers, directory, "branch, metadata", "Switched to branch", toMain, "switch branch");
        std::filesystem::permissions(meta, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
        // The commit is unanalyzed, the open program is not.
        const auto kept = ghidra::storage::WorkingSnapshot::load(working);
        TEST("branch, metadata: the snapshot is the open program again", kept && kept->isAnalyzed());
#ifdef ENIGMA_WRAP_OPEN_PROGRAM
        // The old program can be saved, the one that replaces it cannot.
        failingSave = 2;
        checkRefused(window, answers, directory, "commit, new program", "Checked out commit", history);
        failingSave = 2;
        checkRefused(window, answers, directory, "branch, new program", "Switched to branch", toMain);
        failingSave = 0;
#endif
        answers.item = "main";
        check(window, answers, "branch after failures", [&] { window.onSwitchBranch(); });
        answers.item = ".gbf";
        answers.path = QString(ENIGMA_TESTS_DIR) +
            "/headless_proj/parity20261005210746.rep/idata/00/~00000001.db/db.1.gbf";
        check(window, answers, "import", [&] { window.onImportGhidraProject(); });
    }
    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
