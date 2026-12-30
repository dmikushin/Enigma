/* ###
 * IP: GHIDRA (translated to C++ for Enigma Engine)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 */
/// \file Instruction.cpp
/// \brief Instruction representation in the program listing
#include <ghidra/Instruction.h>
#include <ghidra/InstructionPcode.h>
#include <ghidra/Language.h>
#include <ghidra/Listing.h>
#include <ghidra/Program.h>
#include <ghidra/Register.h>
#include <ghidra/Scalar.h>
#include <ghidra/Varnode.h>
#include <ghidra/PcodeOp.h>
#include <ghidra/RefType.h>
#include <ghidra/ReferenceManager.h>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <sstream>

namespace ghidra {

Instruction::Instruction(Program* program, Address address, const std::string& mnemonic,
                         int length, FlowType* flowType)
    : CodeUnit(program, address, nullptr), mnemonic_(mnemonic), length_(length), flowType_(flowType) {}

int Instruction::getLength() const { return length_; }

const std::string& Instruction::getOperandRefString(int index) const {
    static const std::string empty;
    if (index >= 0 && index < static_cast<int>(operands_.size())) {
        return operands_[index];
    }
    return empty;
}

void Instruction::setOperand(int index, const std::string& ref) {
    if (index >= static_cast<int>(operands_.size())) {
        operands_.resize(index + 1);
    }
    operands_[index] = ref;
}

InstructionPcode Instruction::getPcode() const {
    Language* language = program_ ? program_->getLanguage() : nullptr;
    return language ? language->getPcode(address_) : InstructionPcode();
}

bool Instruction::hasPcode() const { return !getPcode().empty(); }

std::string Instruction::toString() const {
    std::ostringstream ss;
    ss << mnemonic_;
    for (size_t i = 0; i < operands_.size(); i++) {
        if (i == 0) ss << " ";
        else ss << ", ";
        ss << operands_[i];
    }
    return ss.str();
}

std::string Instruction::getDefaultLabelRepresentation() const {
    return mnemonic_;
}

Address Instruction::getFallThrough() const {
    return fallThrough_.isValid() ? fallThrough_ : getDefaultFallThrough();
}

Address Instruction::getDefaultFallThrough() const {
    return address_.isValid() ? address_.add(getLength()) : Address::NO_ADDRESS;
}

Address Instruction::getFallFrom() const {
    if (!program_) return Address::NO_ADDRESS;
    Listing* listing = program_->getListing();
    if (!listing) return Address::NO_ADDRESS;
    Address prevAddr = address_.previous();
    if (!prevAddr.isValid()) return Address::NO_ADDRESS;
    Instruction* prev = listing->getInstructionContaining(prevAddr);
    if (prev && prev->getFallThrough() == address_) {
        return prev->getAddress();
    }
    return Address::NO_ADDRESS;
}

Instruction* Instruction::getNext() const {
    if (!program_) return nullptr;
    return program_->getListing()->getInstructionAfter(address_);
}

Instruction::OperandInfo& Instruction::getOrCreateOperandInfo(int opIndex) {
    if (opIndex >= static_cast<int>(operandInfos_.size())) {
        operandInfos_.resize(opIndex + 1);
    }
    return operandInfos_[opIndex];
}

std::vector<Scalar*> Instruction::getOperandScalars(int opIndex) const {
    if (opIndex < 0 || opIndex >= static_cast<int>(operandInfos_.size()))
        return {};
    return operandInfos_[opIndex].scalars;
}

const RefType* Instruction::getOperandRefType(int opIndex) const {
    if (opIndex < 0 || opIndex >= static_cast<int>(operandInfos_.size())) return nullptr;
    return operandInfos_[opIndex].refType;
}

int Instruction::getOperandSize(int opIndex) const {
    if (opIndex < 0 || opIndex >= static_cast<int>(operandInfos_.size())) return 0;
    return operandInfos_[opIndex].size;
}

void Instruction::setOperandRefType(int opIndex, const RefType* type, int size) {
    OperandInfo& operand = getOrCreateOperandInfo(opIndex);
    operand.refType = type;
    operand.size = size;
}

void Instruction::addOperandScalar(int opIndex, Scalar* s) {
    getOrCreateOperandInfo(opIndex).scalars.push_back(s);
    scalars_.push_back(s);
}

void Instruction::addOperandScalar(int opIndex, std::unique_ptr<Scalar> s) {
    addOperandScalar(opIndex, s.get());
    ownedScalars_.push_back(std::move(s));
}

std::vector<Register*> Instruction::getOperandRegisters(int opIndex) const {
    if (opIndex >= 0 && opIndex < static_cast<int>(operandInfos_.size()) && !operandInfos_[opIndex].registers.empty())
        return operandInfos_[opIndex].registers;
    std::vector<Register*> registers;
    for (const OperandObject& object : getOperandObjects(opIndex))
        if (object.reg) registers.push_back(object.reg);
    return registers;
}

bool Instruction::isMemoryOperand(int opIndex) const {
    return getOperandRefString(opIndex).find('[') != std::string::npos;
}

Register* Instruction::getRegister(int opIndex) const {
    if (isMemoryOperand(opIndex)) return nullptr;
    const std::vector<OperandObject> objects = getOperandObjects(opIndex);
    return objects.size() == 1 ? objects[0].reg : nullptr;
}

std::vector<Instruction::OperandObject> Instruction::getOperandObjects(int opIndex) const {
    std::vector<OperandObject> objects;
    Language* language = program_ ? program_->getLanguage() : nullptr;
    const std::string& text = getOperandRefString(opIndex);
    if (!language || text.empty()) return objects;
    const bool memory = isMemoryOperand(opIndex);
    bool negative = false;
    for (size_t i = 0; i < text.size();) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (std::isalnum(c) || c == '_' || c == '.') {
            size_t end = i;
            while (end < text.size() && (std::isalnum(static_cast<unsigned char>(text[end])) || text[end] == '_' || text[end] == '.')) ++end;
            const std::string word = text.substr(i, end - i);
            if (std::isdigit(c)) {
                const auto value = static_cast<int64_t>(std::strtoull(word.c_str(), nullptr, 0));
                objects.push_back({nullptr, negative ? -value : value});
            } else if (Register* reg = language->getRegister(word)) {
                objects.push_back({reg, 0});
                // Capstone leaves out the scale of an index if it is 1, Ghidra does not.
                const bool index = memory && std::any_of(objects.begin(), objects.end() - 1, [](const OperandObject& o) { return o.reg; });
                if (index && text.find_first_not_of(' ', end) != std::string::npos && text[text.find_first_not_of(' ', end)] != '*')
                    objects.push_back({nullptr, 1});
            }
            negative = false;
            i = end;
        } else {
            if (c == '-') negative = true;
            else if (c == '+' || c == '*') negative = false;
            ++i;
        }
    }
    // RIP + 0x10 is written as the address that it is.
    if (!objects.empty() && objects[0].reg && objects[0].reg->isProgramCounter() && memory)
        for (const Scalar* scalar : getOperandScalars(opIndex))
            return {{nullptr, static_cast<int64_t>(scalar->getUnsignedValue())}};
    return objects;
}

void Instruction::addOperandRegister(int opIndex, Register* r) {
    getOrCreateOperandInfo(opIndex).registers.push_back(r);
}

Reference* Instruction::addOperandReference(int opIndex, Address toAddr,
                                              const RefType* type, SourceType source) {
    if (!program_) return nullptr;
    return program_->getReferenceManager()->addMemoryReference(
        address_, toAddr, type, source, opIndex);
}

std::vector<Reference*> Instruction::getOperandReferences(int opIndex) const {
    if (!program_) return {};
    return program_->getReferenceManager()->getReferencesFrom(address_, opIndex);
}

} // namespace ghidra
