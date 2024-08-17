#include <alcatraz/cfsolver.hpp>
#include <loguru.hpp>

#include <algorithm>

bool Alcatraz::CFSolver::Solve()
{
	return GatherRoutines() && CreateBasicBlocks();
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
						m_Routines.push_back({ .OriginalAddr = PushAddress, .ReassembledAddr = 0, .FirstCMPAddr = Ins.runtime_address });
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
bool Alcatraz::CFSolver::CreateBasicBlocks()
{
	for (const auto& Routine : m_Routines)
	{
		// You would assume that this would be enough, but you would be wrong.
		// Alcatraz does not fully understand how basic blocks work, or they are doing this for anti analysis.
		// Pretty much, they have basic blocks with multiple entry points, so we will need to further break down basic blocks.
		// 
		// The way we will do this is to follow dispatcher blocks through until the end, and ensuring that any jump
		// out is the end of the block, and the target is the beginning of a block.
		// 
		// If the above criteria is not met, we will simply manually break down the block.
		//
		const auto& DispatcherBlocks = GetDispatcherBlocks(Routine);

		for (const auto& Block : DispatcherBlocks)
		{
			// TODO: add iterating instructions, being able to identify dispatcher ends (e.g. jumps out, retn, dispatcher index decryption)
		}
	}

	return true;
}

std::vector<Alcatraz::CFSolver::DispatcherBlock> Alcatraz::CFSolver::GetDispatcherBlocks(const FlattenedRoutine& Routine)
{
	std::vector<DispatcherBlock> Result = {};

	ZyanU64 RuntimeAddress = Routine.FirstCMPAddr;
	ZyanU64 MaxAddress = m_State->AlcatrazSection.VirtualAddress + m_State->AlcatrazSection.Misc.VirtualSize;
	ZydisDisassembledInstruction Ins;

	DispatcherBlock CurrentBlock = {};
	int Index = 0;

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

			// We will be iterating through a strict list of instructions.
			// This is not very robust (in terms of resilience to junk code, etc)
			// but should be 100% accurate with default Alcatraz.
			//
			// Here is an example of a dispatcher block jump:
			/*
			cmp     eax, IMM
			jnz     short NEXT_CHECK
			popf
			pop     rax
			jmp     DISPATCHER
			*/

			bool Finished = false;
			switch (Index)
			{
			case 0:
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_CMP &&
					Ins.info.operand_count_visible == 2 &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					Ins.operands[0].reg.value == m_State->DispatcherRegister &&
					Ins.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
				{
					CurrentBlock.Index = Ins.operands[1].imm.value.u;
					Index++;
				}
				else
				{
					Finished = true;
				}
				break;
			case 1:
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_JNZ &&
					Ins.info.operand_count_visible == 1 &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
				{
					Index++;
				}
				else
				{
					Finished = true;
				}
				break;
			case 2:
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_POPF)
				{
					Index++;
				}
				else
				{
					Finished = true;
				}
				break;
			case 3:
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_POP &&
					Ins.info.operand_count_visible == 1 &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					Ins.operands[0].reg.value == ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, m_State->DispatcherRegister))
				{
					Index++;
				}
				else
				{
					Finished = true;
				}
				break;
			case 4:
				if (Ins.info.mnemonic == ZYDIS_MNEMONIC_JMP &&
					Ins.info.operand_count_visible == 1 &&
					Ins.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
				{
					Index = 0;
					if (ZYAN_FAILED(ZydisCalcAbsoluteAddress(&Ins.info, &Ins.operands[0], Ins.runtime_address, &CurrentBlock.Address)))
					{
						LOG_F(ERROR, "Failed to calculate dispatcher block JMP!");
						Finished = true;
					}

					Result.push_back(CurrentBlock);
					CurrentBlock = {};
				}
				else
				{
					Finished = true;
				}
				break;

			default:
				LOG_F(ERROR, "This should not be possible. There is a logic error.");
				std::exit(1);
			}

			if (Finished)
				break;
		}
		else
		{
			++RuntimeAddress;
		}
	}

	// Sort the dispatcher blocks by index.
	//
	std::sort(Result.begin(), Result.end(), [](const DispatcherBlock& a, const DispatcherBlock& b) {
		return a.Index < b.Index;
		});

	// Check for missing indices.
	//
	for (size_t i = 1; i < Result.size(); i++)
	{
		if (Result[i].Index != Result[i - 1].Index + 1)
		{
			LOG_F(ERROR, "Missing dispatcher block index between %d and %d", Result[i - 1].Index, Result[i].Index);
			std::exit(1);
		}
	}

#if 0
	for (const auto& DispatchBlock : Result)
	{
		LOG_F(INFO, "Dispatcher Block: %d - 0x%08X", DispatchBlock.Index, DispatchBlock.Address);
	}
#endif

	return Result;
}