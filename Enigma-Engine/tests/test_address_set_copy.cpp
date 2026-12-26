// A copy of an AddressSet has ranges of its own: changing or destroying either
// set leaves the other alone. subtract() and unionSet() work on such copies.
// The model is a plain set of offsets.
#include <ghidra/AddressSet.h>
#include <ghidra/AddressSpace.h>

#include <iostream>
#include <random>
#include <set>

using namespace ghidra;

static int passed = 0, total = 0;
#define TEST(n, x) do { total++; if(x){std::cout<<"[PASS] "<<n<<"\n";passed++;} \
  else{std::cout<<"[FAIL] "<<n<<"\n";} } while(0)

static GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
static Address at(int64_t offset) { return Address(&ram, offset); }

static bool holds(const AddressSet& set, const std::set<int>& model) {
    if (set.getNumAddresses() != static_cast<int64_t>(model.size())) return false;
    int64_t listed = 0;
    for (const AddressRange& range : set.toList()) listed += range.getLength();
    if (listed != static_cast<int64_t>(model.size())) return false;
    for (int i = 0; i < 300; ++i)
        if (set.contains(at(i)) != (model.count(i) == 1)) return false;
    return true;
}

int main() {
    AddressSet original;
    for (int i = 0; i < 5; ++i) original.add(at(100 * i), at(100 * i + 9));
    const AddressSet rest = original.subtract(AddressSet(at(100), at(409)));
    TEST("subtract() removes ranges", rest.getNumAddressRanges() == 1);
    TEST("subtract() leaves its operand alone",
         original.getNumAddressRanges() == 5 && original.toList().size() == 5);
    const AddressSet both = original.unionSet(AddressSet(at(50), at(59)));
    TEST("unionSet() leaves its operand alone",
         both.toList().size() == 6 && original.toList().size() == 5);

    // Random changes to sets which are copied, moved and assigned meanwhile
    std::mt19937 random(1);
    AddressSet sets[3];
    std::set<int> models[3];
    bool same = true;
    for (int step = 0; step < 20000 && same; ++step) {
        const int a = random() % 3, b = random() % 3, start = random() % 290, end = start + random() % 10;
        switch (random() % 8) {
        case 0: sets[a] = sets[b]; models[a] = models[b]; break;
        case 1: {
            AddressSet taken(std::move(sets[a]));
            const bool emptied = sets[a].isEmpty() && sets[a].getNumAddresses() == 0;
            sets[a] = std::move(taken);
            same = emptied;
            break;
        }
        case 2: if (random() % 10 == 0) { sets[a].clear(); models[a].clear(); } break;
        case 3: case 4: case 5:
            sets[a].remove(at(start), at(end));
            for (int i = start; i <= end; ++i) models[a].erase(i);
            break;
        default:
            sets[a].add(at(start), at(end));
            for (int i = start; i <= end; ++i) models[a].insert(i);
        }
        for (int i = 0; i < 3; ++i) same = same && holds(sets[i], models[i]);
    }
    TEST("20000 random changes agree with the model", same);

    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
