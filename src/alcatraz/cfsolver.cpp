#include <alcatraz/cfsolver.hpp>
#include <loguru.hpp>

bool Alcatraz::CFSolver::Solve()
{
	return GatherRoutines();
}

bool Alcatraz::CFSolver::GatherRoutines()
{
	ZyanU64 RuntimeAddress = m_State->AlcatrazSection.VirtualAddress;
	ZyanU64 MaxAddress = m_State->AlcatrazSection.VirtualAddress + m_State->AlcatrazSection.Misc.VirtualSize;
	ZydisDisassembledInstruction Ins;

	bool FoundPush = false;
	ZyanU64 PushAddress = 0;
	int DecryptionInsCount = 0;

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

			if (FoundPush)
			{
				if (m_DecryptionMnemonics.count(Ins.info.mnemonic))
				{
					++DecryptionInsCount;
				}
				else
				{
					if (DecryptionInsCount >= 10 &&
						Ins.info.mnemonic == ZYDIS_MNEMONIC_CMP &&
						Ins.info.operand_count_visible == 2 &&
						Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
						Ins.operands[0].reg.value == m_State->DispatcherRegister &&
						Ins.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
					{
						m_Routines.push_back({ .OriginalAddr = PushAddress, .ReassembledAddr = 0 });
					}

					FoundPush = false;
					DecryptionInsCount = 0;
				}
			}
			else if (Ins.info.mnemonic == ZYDIS_MNEMONIC_PUSH &&
				Ins.info.operand_count_visible == 1 &&
				Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				Ins.operands[0].reg.value == ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, m_State->DispatcherRegister))
			{
				FoundPush = true;
				PushAddress = Ins.runtime_address;
			}
		}
		else
		{
			++RuntimeAddress;
		}
	}

	LOG_F(INFO, "Flattened routine count -> %d", m_Routines.size());
	return !m_Routines.empty();
}