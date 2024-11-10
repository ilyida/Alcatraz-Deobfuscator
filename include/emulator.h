#pragma once
#include <cstdint>
#include <stdexcept>

#include <Zydis/Zydis.h>
#include <idadefs.h>

namespace Emulator
{
	struct Reg_t
	{
		union
		{
			uint64_t u64;
			uint32_t u32;
			uint16_t u16;
			uint8_t u8;
		};
	};

	inline bool _mov(Reg_t& Reg, const ZydisDisassembledInstruction& Ins)
	{
		if (Ins.info.operand_count_visible < 2 ||
			Ins.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
			Ins.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
			return false;

		// Simulate zero extension.
		//
		Reg.u64 = 0;

		switch (ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, Ins.operands[0].reg.value))
		{
		case 64:
			Reg.u64 = Ins.operands[1].imm.value.u;
			break;
		case 32:
			Reg.u32 = Ins.operands[1].imm.value.u;
			break;
		case 16:
			Reg.u16 = Ins.operands[1].imm.value.u;
			break;
		case 8:
			Reg.u8 = Ins.operands[1].imm.value.u;
			break;

		default:
			throw std::runtime_error("This should never happen!");
		}

		return true;
	}
	inline bool _not(Reg_t& Reg, const ZydisDisassembledInstruction& Ins)
	{
		switch (ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, Ins.operands[0].reg.value))
		{
		case 64:
			Reg.u64 = ~Reg.u64;
			break;
		case 32:
			Reg.u32 = ~Reg.u32;
			break;
		case 16:
			Reg.u16 = ~Reg.u16;
			break;
		case 8:
			Reg.u8 = ~Reg.u8;
			break;

		default:
			throw std::runtime_error("This should never happen!");
		}

		return true;
	}
	inline bool _add(Reg_t& Reg, const ZydisDisassembledInstruction& Ins)
	{
		if (Ins.info.operand_count_visible < 2 ||
			Ins.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
			Ins.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
			return false;

		switch (ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, Ins.operands[0].reg.value))
		{
		case 64:
			Reg.u64 += Ins.operands[1].imm.value.u;
			break;
		case 32:
			Reg.u32 += Ins.operands[1].imm.value.u;
			break;
		case 16:
			Reg.u16 += Ins.operands[1].imm.value.u;
			break;
		case 8:
			Reg.u8 += Ins.operands[1].imm.value.u;
			break;

		default:
			throw std::runtime_error("This should never happen!");
		}

		return true;
	}
	inline bool _xor(Reg_t& Reg, const ZydisDisassembledInstruction& Ins)
	{
		if (Ins.info.operand_count_visible < 2 ||
			Ins.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
			Ins.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
			return false;

		switch (ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, Ins.operands[0].reg.value))
		{
		case 64:
			Reg.u64 ^= Ins.operands[1].imm.value.u;
			break;
		case 32:
			Reg.u32 ^= Ins.operands[1].imm.value.u;
			break;
		case 16:
			Reg.u16 ^= Ins.operands[1].imm.value.u;
			break;
		case 8:
			Reg.u8 ^= Ins.operands[1].imm.value.u;
			break;

		default:
			throw std::runtime_error("This should never happen!");
		}

		return true;
	}
	inline bool _rol(Reg_t& Reg, const ZydisDisassembledInstruction& Ins)
	{
		if (Ins.info.operand_count_visible < 2 ||
			Ins.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
			Ins.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
			return false;

		switch (ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, Ins.operands[0].reg.value))
		{
		case 64:
			Reg.u64 = __ROL__(Reg.u64, Ins.operands[1].imm.value.u);
			break;
		case 32:
			Reg.u32 = __ROL__(Reg.u32, Ins.operands[1].imm.value.u);
			break;
		case 16:
			Reg.u16 = __ROL__(Reg.u16, Ins.operands[1].imm.value.u);
			break;
		case 8:
			Reg.u8 = __ROL__(Reg.u8, Ins.operands[1].imm.value.u);
			break;

		default:
			throw std::runtime_error("This should never happen!");
		}

		return true;
	}

	/**
	 * @brief Emulates an instruction, assuming a register and IMM operand pair.
	 * @returns Whether the instruction was emulated.
	 */
	inline bool EmulateBasicIns(Reg_t& Reg, const ZydisDisassembledInstruction& Ins)
	{
		switch (Ins.info.mnemonic)
		{
		case ZYDIS_MNEMONIC_MOV: return _mov(Reg, Ins);
		case ZYDIS_MNEMONIC_NOT: return _not(Reg, Ins);
		case ZYDIS_MNEMONIC_ADD: return _add(Reg, Ins);
		case ZYDIS_MNEMONIC_XOR: return _xor(Reg, Ins);
		case ZYDIS_MNEMONIC_ROL: return _rol(Reg, Ins);

		default:
			return false;
		}
	}
}
