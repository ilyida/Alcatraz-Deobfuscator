#include <alcatraz/mutation.h>
#include <alcatraz/alcatraz.h>
#include <loguru.hpp>
#include <emulator.h>

bool Alcatraz::MutationSolver::Solve()
{
    return SolveLeaMutation() && SolveAddMutation() && SolveMovImmMutation();
}


bool Alcatraz::MutationSolver::SolveLeaMutation()
{
	if (!m_State->Solver->GetDeobfuscatedSection())
	{
		return false;
	}

	ZyanU64 RuntimeAddress = m_State->Solver->GetDeobfuscatedSection()->VirtualAddress;
	ZyanU64 MaxAddress = m_State->Solver->GetDeobfuscatedSection()->VirtualAddress + m_State->Solver->GetDeobfuscatedSection()->Misc.VirtualSize;
	ZydisDisassembledInstruction Ins;

	int Index = 0;
	ZydisDisassembledInstruction LeaIns;
	ZydisDisassembledInstruction SubIns;

	while (RuntimeAddress <= MaxAddress)
	{
		if (ZYAN_SUCCESS(ZydisDisassembleIntel(
			ZYDIS_MACHINE_MODE_LONG_64,
			RuntimeAddress,
			m_State->ImageBuffer.get() + RuntimeAddress,
			m_State->ImageBufferSize - RuntimeAddress,
			&Ins)))
		{
			RuntimeAddress += Ins.info.length;

			switch (Index)
			{
			case 0:
			{
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_LEA &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					Ins.operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
					Ins.operands[1].mem.type == ZYDIS_MEMOP_TYPE_AGEN &&
					Ins.operands[1].mem.base == ZYDIS_REGISTER_RIP)
				{
					LeaIns = Ins;
					Index++;
				}

				break;
			}
			case 1:
			{
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_PUSHF)
				{
					Index++;
				}
				else
				{
					Index = 0;
				}

				break;
			}
			case 2:
			{
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_SUB &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					Ins.operands[0].reg.value == LeaIns.operands[0].reg.value &&
					Ins.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
				{
					SubIns = Ins;
					Index++;
				}
				else
				{
					Index = 0;
				}

				break;
			}
			case 3:
			{
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_POPF)
				{
					ZydisEncoderRequest Req = {};
					Req.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
					Req.mnemonic = ZYDIS_MNEMONIC_LEA;
					Req.operand_count = 2;
					Req.operands[0].type = ZYDIS_OPERAND_TYPE_REGISTER;
					Req.operands[0].reg.value = LeaIns.operands[0].reg.value;
					Req.operands[1].type = ZYDIS_OPERAND_TYPE_MEMORY;
					Req.operands[1].mem.base = ZYDIS_REGISTER_RIP;
					Req.operands[1].mem.displacement = LeaIns.runtime_address + LeaIns.info.length + LeaIns.operands[1].mem.disp.value - SubIns.operands[1].imm.value.u;
					Req.operands[1].mem.size = 8;

					ZyanUSize InsLength = RuntimeAddress - LeaIns.runtime_address;
					if (ZYAN_FAILED(ZydisEncoderEncodeInstructionAbsolute(&Req, m_State->ImageBuffer.get() + LeaIns.runtime_address, &InsLength, LeaIns.runtime_address)))
					{
						LOG_F(ERROR, "Failed to encode LEA instruction!");
						std::exit(1);
					}

					if (ZYAN_FAILED(ZydisEncoderNopFill(m_State->ImageBuffer.get() + LeaIns.runtime_address + InsLength, RuntimeAddress - (LeaIns.runtime_address + InsLength))))
					{
						LOG_F(ERROR, "Failed to encode NOP fill!");
						std::exit(1);
					}

					m_State->Stats.LeaMutationCount++;
				}

				Index = 0;
				break;
			}
			}
		}
		else
		{
			++RuntimeAddress;
		}
	}

    return true;
}

bool Alcatraz::MutationSolver::SolveAddMutation()
{
	if (!m_State->Solver->GetDeobfuscatedSection())
	{
		return false;
	}

	ZyanU64 RuntimeAddress = m_State->Solver->GetDeobfuscatedSection()->VirtualAddress;
	ZyanU64 MaxAddress = m_State->Solver->GetDeobfuscatedSection()->VirtualAddress + m_State->Solver->GetDeobfuscatedSection()->Misc.VirtualSize;
	ZydisDisassembledInstruction Ins;

	int Index = 0;
	ZydisDisassembledInstruction PushIns;
	ZydisDisassembledInstruction SubIns;

	while (RuntimeAddress <= MaxAddress)
	{
		if (ZYAN_SUCCESS(ZydisDisassembleIntel(
			ZYDIS_MACHINE_MODE_LONG_64,
			RuntimeAddress,
			m_State->ImageBuffer.get() + RuntimeAddress,
			m_State->ImageBufferSize - RuntimeAddress,
			&Ins)))
		{
			RuntimeAddress += Ins.info.length;

			switch (Index)
			{
			case 0:
			{
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_PUSH &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER)
				{
					PushIns = Ins;
					Index++;
				}

				break;
			}
			case 1:
			{
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_NOT &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					Ins.operands[0].reg.value == PushIns.operands[0].reg.value)
				{
					Index++;
				}
				else
				{
					Index = 0;
				}

				break;
			}
			case 2:
			{
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_SUB &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					Ins.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					Ins.operands[1].reg.value == PushIns.operands[0].reg.value)
				{
					SubIns = Ins;
					Index++;
				}
				else
				{
					Index = 0;
				}

				break;
			}
			case 3:
			{
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_POP &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					Ins.operands[0].reg.value == PushIns.operands[0].reg.value)
				{
					Index++;
				}
				else
				{
					Index = 0;
				}

				break;
			}
			case 4:
			{
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_SUB &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					Ins.operands[0].reg.value == SubIns.operands[0].reg.value &&
					Ins.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
					Ins.operands[1].imm.value.u == 1)
				{
					ZydisEncoderRequest Req = {};
					Req.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
					Req.mnemonic = ZYDIS_MNEMONIC_ADD;
					Req.operand_count = 2;
					Req.operands[0].type = ZYDIS_OPERAND_TYPE_REGISTER;
					Req.operands[0].reg.value = SubIns.operands[0].reg.value;
					Req.operands[1].type = ZYDIS_OPERAND_TYPE_REGISTER;
					Req.operands[1].reg.value = SubIns.operands[1].reg.value;

					ZyanUSize InsLength = RuntimeAddress - PushIns.runtime_address;
					if (ZYAN_FAILED(ZydisEncoderEncodeInstructionAbsolute(&Req, m_State->ImageBuffer.get() + PushIns.runtime_address, &InsLength, PushIns.runtime_address)))
					{
						LOG_F(ERROR, "Failed to encode ADD instruction!");
						std::exit(1);
					}

					if (ZYAN_FAILED(ZydisEncoderNopFill(m_State->ImageBuffer.get() + PushIns.runtime_address + InsLength, RuntimeAddress - (PushIns.runtime_address + InsLength))))
					{
						LOG_F(ERROR, "Failed to encode NOP fill!");
						std::exit(1);
					}

					m_State->Stats.AddMutationCount++;
				}

				Index = 0;
				break;
			}
			}
		}
		else
		{
			++RuntimeAddress;
		}
	}

	return true;
}

bool Alcatraz::MutationSolver::SolveMovImmMutation()
{
	ZyanU64 RuntimeAddress = m_State->Solver->GetDeobfuscatedSection()->VirtualAddress;
	ZyanU64 MaxAddress = m_State->Solver->GetDeobfuscatedSection()->VirtualAddress + m_State->Solver->GetDeobfuscatedSection()->Misc.VirtualSize;
	ZydisDisassembledInstruction Ins;

	while (RuntimeAddress <= MaxAddress)
	{
		if (ZYAN_SUCCESS(ZydisDisassembleIntel(
			ZYDIS_MACHINE_MODE_LONG_64,
			RuntimeAddress,
			m_State->ImageBuffer.get() + RuntimeAddress,
			m_State->ImageBufferSize - RuntimeAddress,
			&Ins)))
		{
			RuntimeAddress += Ins.info.length;

			ZydisRegister Reg = IsSolvingImm(Ins.runtime_address);
			if (Reg != ZYDIS_REGISTER_NONE)
			{
				uint64_t Value = 0;
				size_t TotalSize = 0;
				if (SolveImmMutation(Ins.runtime_address, Reg, Value, &TotalSize))
				{
					ZydisEncoderRequest Req = {};
					Req.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
					Req.mnemonic = ZYDIS_MNEMONIC_MOV;
					Req.operand_count = 2;
					Req.operands[0].type = ZYDIS_OPERAND_TYPE_REGISTER;
					Req.operands[0].reg.value = Reg;
					Req.operands[1].type = ZYDIS_OPERAND_TYPE_IMMEDIATE;

					switch (ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, Req.operands[0].reg.value))
					{
					case 64:
						Req.operands[1].imm.s = static_cast<int64_t>(Value);
						break;
					case 32:
						Req.operands[1].imm.s = static_cast<int32_t>(Value);
						break;
					case 16:
						Req.operands[1].imm.s = static_cast<int16_t>(Value);
						break;
					case 8:
						Req.operands[1].imm.s = static_cast<int8_t>(Value);
						break;

					default:
						throw std::runtime_error("This should never happen!");
					}

					ZyanUSize InsLength = TotalSize;
					if (ZYAN_FAILED(ZydisEncoderEncodeInstructionAbsolute(&Req, m_State->ImageBuffer.get() + Ins.runtime_address, &InsLength, Ins.runtime_address)))
					{
						LOG_F(ERROR, "Failed to encode MOV instruction!");
						std::exit(1);
					}

					if (ZYAN_FAILED(ZydisEncoderNopFill(m_State->ImageBuffer.get() + Ins.runtime_address + InsLength, TotalSize - InsLength)))
					{
						LOG_F(ERROR, "Failed to encode NOP fill!");
						std::exit(1);
					}

					m_State->Stats.MovImmMutationCount++;
					RuntimeAddress = Ins.runtime_address + TotalSize;
				}
			}
		}
		else
		{
			++RuntimeAddress;
		}
	}

    return true;
}


ZydisRegister Alcatraz::MutationSolver::IsSolvingImm(uint64_t RIP)
{
	ZyanU64 RuntimeAddress = RIP;
	ZydisDisassembledInstruction Ins;

	bool NotFoundMov = true;
	ZyanU64 PushAddress = 0;
	int DecryptionInsCount = 0;

	ZydisRegister ImmRegister = ZYDIS_REGISTER_NONE;

	while (ZYAN_SUCCESS(ZydisDisassembleIntel(
		ZYDIS_MACHINE_MODE_LONG_64,
		RuntimeAddress,
		m_State->ImageBuffer.get() + RuntimeAddress,
		m_State->ImageBufferSize - RuntimeAddress,
		&Ins)))
	{
		RuntimeAddress += Ins.info.length;

		// We are looking for a `push reg` followed by atleast
		// 10 instructions related to decrypting a dispatcher index.
		// 
		// Then we check to make sure the next instruction is a `cmp reg, imm`.
		// If all the criteria is met, we add it as a flattened routine.
		//
		// Example opcode:
		/*
		push    rax
		pushf
		mov     eax, 2D46F2DBh
		pushf
		not     eax
		add     eax, 0A04DCB24h
		xor     eax, 0D49A20EDh
		rol     eax, 8Dh
		popf
		...
		cmp     eax, 0
		*/
		if (NotFoundMov)
		{
			if (Ins.info.mnemonic == ZYDIS_MNEMONIC_MOV &&
				Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				Ins.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
			{
				ImmRegister = Ins.operands[0].reg.value;
				NotFoundMov = false;
			}
			else
			{
				return ZYDIS_REGISTER_NONE;
			}
		}
		else
		{
			if (m_DecryptionMnemonics.count(Ins.info.mnemonic))
			{
				if (Ins.info.mnemonic != ZYDIS_MNEMONIC_PUSHF &&
					Ins.info.mnemonic != ZYDIS_MNEMONIC_POPF &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					Ins.operands[0].reg.value != ImmRegister)
				{
					if (DecryptionInsCount >= 5)
					{
						return ImmRegister;
					}
					else
					{
						return ZYDIS_REGISTER_NONE;
					}
				}

				++DecryptionInsCount;
			}
			else
			{
				if (DecryptionInsCount >= 5)
				{
					return ImmRegister;
				}

				// The instruction is after decrypting an index, but is not a CMP.
				//
				return ZYDIS_REGISTER_NONE;
			}
		}
	}

	return ZYDIS_REGISTER_NONE;
}

bool Alcatraz::MutationSolver::SolveImmMutation(uint64_t RIP, ZydisRegister TargetReg, uint64_t& Register, uint64_t* OutTotalSize)
{
	constexpr std::array<ZydisMnemonic, 3> IgnoredMnemonics
	{
		ZYDIS_MNEMONIC_PUSH,
		ZYDIS_MNEMONIC_PUSHF,
		ZYDIS_MNEMONIC_POPF,
	};
	const auto IsIgnoredMnemonic = [IgnoredMnemonics](ZydisMnemonic Mnemonic)
		{
			for (const auto& Ignored : IgnoredMnemonics)
			{
				if (Mnemonic == Ignored)
				{
					return true;
				}
			}

			return false;
		};

	Emulator::Reg_t Result = {};

	ZyanU64 RuntimeAddress = RIP;
	ZydisDisassembledInstruction Ins;

	int EmulatedCount = 0;

	while (ZYAN_SUCCESS(ZydisDisassembleIntel(
		ZYDIS_MACHINE_MODE_LONG_64,
		RuntimeAddress,
		m_State->ImageBuffer.get() + RuntimeAddress,
		m_State->ImageBufferSize - RuntimeAddress,
		&Ins)))
	{
		RuntimeAddress += Ins.info.length;

		// Skip ignored mnemonics.
		//
		if (IsIgnoredMnemonic(Ins.info.mnemonic))
		{
			if (OutTotalSize)
			{
				*OutTotalSize += Ins.info.length;
			}

			continue;
		}

		// All IMM decryption instructions should have the first operand be the target register.
		//
		if (Ins.info.mnemonic != ZYDIS_MNEMONIC_PUSHF &&
			Ins.info.mnemonic != ZYDIS_MNEMONIC_POPF &&
			Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			Ins.operands[0].reg.value != TargetReg)
		{
			break;
		}

		// Emulate until failure.
		//
		if (!Emulator::EmulateBasicIns(Result, Ins))
		{
			break;
		}
		else
		{
			if (OutTotalSize)
			{
				*OutTotalSize += Ins.info.length;
			}

			EmulatedCount++;
		}
	}

	Register = Result.u64;
	return EmulatedCount >= 5;
}
