#include <alcatraz/cfsolver.h>
#include <emulator.h>
#include <loguru.hpp>

#include <array>
#include <queue>
#include <algorithm>

bool Alcatraz::CFSolver::Solve()
{
	return GatherRoutines() && CreateBasicBlocks() && EmitBasicBlocks();
}


bool Alcatraz::CFSolver::GatherRoutines()
{
	ZyanU64 RuntimeAddress = m_State->AlcatrazSection.VirtualAddress;
	ZyanU64 MaxAddress = m_State->AlcatrazSection.VirtualAddress + m_State->AlcatrazSection.Misc.VirtualSize;
	ZydisDisassembledInstruction Ins;

	FlattenedRoutine CurrentRoutine = {};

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

			if (IsDispatcherStart(Ins.runtime_address, &CurrentRoutine))
			{
				m_Routines.push_back(CurrentRoutine);
				RuntimeAddress = CurrentRoutine.FirstCMPAddr;
			}
		}
		else
		{
			++RuntimeAddress;
		}
	}

	LOG_F(INFO, "Flattened routine count -> %lld", m_Routines.size());
	return !m_Routines.empty();
}

bool Alcatraz::CFSolver::CreateBasicBlocks()
{
	for (auto& Routine : m_Routines)
	{
		// Alcatraz does not handle basic blocks properly, which greatly complicates
		// unflattening control flow. The incorrect handling Alcatraz does is creating
		// basic blocks with multiple entry points.
		// 
		// This means we will have to check every basic blocks exit point, and validate
		// it leads to the start of a basic block. If not we will split the basic block.
		//
		if (!AssembleBasicBlocks(Routine) || !FixBasicBlocks(Routine))
		{
			return false;
		}
	}

	return true;
}

bool Alcatraz::CFSolver::EmitBasicBlocks()
{


	return true;
}


bool Alcatraz::CFSolver::AssembleBasicBlocks(FlattenedRoutine& Routine)
{
	const auto& DispatcherBlocks = GetDispatcherBlocks(Routine);
	for (const auto& Block : DispatcherBlocks)
	{
		FlattenedRoutine::BasicBlock CurrentBlock = {};

		ZyanU64 RuntimeAddress = Block.Address;
		ZydisDisassembledInstruction Ins;

		auto BlockCompleted = [&](bool AddIns = true)
			{
				if (AddIns)
					CurrentBlock.Instructions.push_back(Ins);

				Routine.BasicBlocks.push_back(CurrentBlock);
				CurrentBlock = {};
			};

		while (ZYAN_SUCCESS(ZydisDisassembleIntel(
			ZYDIS_MACHINE_MODE_LONG_64,
			RuntimeAddress,
			m_State->ImageBuffer.get() + RuntimeAddress,
			m_State->ImageBufferSize - RuntimeAddress,
			&Ins)))
		{
			if (FixAntiDisasm(RuntimeAddress))
			{
				continue;
			}

			if (!CurrentBlock.OriginalAddr)
			{
				CurrentBlock.OriginalAddr = RuntimeAddress;
			}

			RuntimeAddress += Ins.info.length;

			// There are a few different ways that alcatraz basic blocks
			// create edges.
			//
			// 1. Decrypting dispatcher index and jumping to dispatcher. This is the most common.
			// 2. Directly jumping to block handler. Even simpler.
			// 3. Directly jumping to the middle of a handler. This is where
			//    the previous deobfuscator I made failed. To fix this we need to split
			//    basic blocks if there are multiple entry points.

			// Handle simple block ends.
			//
			if (Ins.info.mnemonic == ZYDIS_MNEMONIC_RET)
			{
				BlockCompleted();
				break;
			}
			else if (Ins.info.mnemonic == ZYDIS_MNEMONIC_CALL)
			{
				CurrentBlock.Edge.Valid = true;
				CurrentBlock.Edge.IsSolved = true;
				CurrentBlock.Edge.InstructionAddr = Ins.runtime_address;
				CurrentBlock.Edge.BlockAddr = Ins.runtime_address + Ins.info.length;
				BlockCompleted();
				continue;
			}

			// Type 1.
			//
			else if (IsSolvingDispatcherIndex(Ins.runtime_address))
			{
				CurrentBlock.Edge.Valid = true;
				CurrentBlock.Edge.InstructionAddr = Ins.runtime_address;

				uint64_t Index = 0;
				if (!SolveDispatcherIndex(Ins.runtime_address, Index))
				{
					// We cannot safely continue now, so we should return.
					//
					LOG_F(ERROR, "Failed to solve dispatcher index while assembling basic blocks!");
					return false;
				}
				CurrentBlock.Edge.BlockAddr = DispatcherBlocks[Index].Address;

				// Cursed fix but IDC anymore.
				// 
				// Fix pushing back basic blocks with 0 instructions that simply
				// redirect the unconditional edge.
				// 
				// The basic block that will be redirected should always be the previous one.
				//
				if (CurrentBlock.Instructions.size() == 0)
				{
					Routine.BasicBlocks[Routine.BasicBlocks.size() - 1].Edge.BlockAddr = CurrentBlock.Edge.BlockAddr;
					CurrentBlock = {};
					break;
				}

				CurrentBlock.Edge.IsSolved = true;
				BlockCompleted(false);
				break;
			}

			// Type 2 and 3.
			//
			else if (IsJump(Ins))
			{
				// Unsolved unconditional jumps.
				// 
				// We should not catch any handler jumps here as the dispatcher idx
				// decryption detection above should catch it earlier.
				//
				CurrentBlock.Edge.Valid = true;
				CurrentBlock.Edge.InstructionAddr = Ins.runtime_address;

				if ((Ins.operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY && Ins.operands[0].mem.base == ZYDIS_REGISTER_RIP) ||
					(Ins.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && Ins.operands[0].imm.is_relative))
				{
					ZyanU64 JumpRIP = 0;
					if (ZYAN_FAILED(ZydisCalcAbsoluteAddress(&Ins.info, &Ins.operands[0], Ins.runtime_address, &JumpRIP)))
					{
						LOG_F(ERROR, "Failed to resolve jump while collecting and fixing basic blocks.");
						std::exit(1);
					}

					CurrentBlock.Edge.IsSolved = true;
					CurrentBlock.Edge.BlockAddr = JumpRIP;

					if (IsSolvingDispatcherIndex(CurrentBlock.Edge.BlockAddr))
					{
						uint64_t Index = 0;
						if (!SolveDispatcherIndex(CurrentBlock.Edge.BlockAddr, Index))
						{
							// We cannot safely continue now, so we should return.
							//
							LOG_F(ERROR, "Failed to solve dispatcher index while assembling basic blocks!");
							return false;
						}
						CurrentBlock.Edge.BlockAddr = DispatcherBlocks[Index].Address;
					}
				}

				BlockCompleted();
				break;
			}
			else if (IsCondJump(Ins))
			{
				CurrentBlock.Edge.Valid = true;
				CurrentBlock.Edge.IsSolved = true;
				CurrentBlock.Edge.InstructionAddr = Ins.runtime_address;
				CurrentBlock.Edge.BlockAddr = Ins.runtime_address + Ins.info.length;

				CurrentBlock.ConditionalEdge.Valid = true;
				CurrentBlock.ConditionalEdge.InstructionAddr = Ins.runtime_address;

				if ((Ins.operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY && Ins.operands[0].mem.base == ZYDIS_REGISTER_RIP) ||
					(Ins.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && Ins.operands[0].imm.is_relative))
				{
					ZyanU64 JumpRIP = 0;
					if (ZYAN_FAILED(ZydisCalcAbsoluteAddress(&Ins.info, &Ins.operands[0], Ins.runtime_address, &JumpRIP)))
					{
						LOG_F(ERROR, "Failed to resolve jump while collecting and fixing basic blocks.");
						return false;
					}

					CurrentBlock.ConditionalEdge.IsSolved = true;
					CurrentBlock.ConditionalEdge.BlockAddr = JumpRIP;

					if (IsSolvingDispatcherIndex(CurrentBlock.ConditionalEdge.BlockAddr))
					{
						uint64_t Index = 0;
						if (!SolveDispatcherIndex(CurrentBlock.ConditionalEdge.BlockAddr, Index))
						{
							// We cannot safely continue now, so we should return.
							//
							LOG_F(ERROR, "Failed to solve dispatcher index while assembling basic blocks!");
							return false;
						}
						CurrentBlock.ConditionalEdge.BlockAddr = DispatcherBlocks[Index].Address;
					}
				}

				BlockCompleted();
				continue;
			}

			CurrentBlock.Instructions.push_back(Ins);
		}
	}

	return true;
}

bool Alcatraz::CFSolver::FixBasicBlocks(FlattenedRoutine& Routine)
{
	std::vector<FlattenedRoutine::BasicBlock> PendingBlocks;
	std::queue<size_t> BlocksToProcess;

	auto ProcessEdge = [&](uint32_t EdgeAddr, const char* EdgeName)
		{
			if (EdgeAddr >= m_State->AlcatrazSection.VirtualAddress && !IsBlockStart(Routine, EdgeAddr))
			{
				//LOG_F(ERROR, "0x%08X - Bad %s!", EdgeAddr, EdgeName);

				auto ContainingBlockIdx = GetBlockIndexFromIns(Routine, EdgeAddr);
				if (ContainingBlockIdx.has_value())
				{
					auto NewBlock = SplitBlock(Routine.BasicBlocks[ContainingBlockIdx.value()], EdgeAddr);
					if (NewBlock.has_value())
					{
						Routine.BasicBlocks.push_back(NewBlock.value());
						BlocksToProcess.push(Routine.BasicBlocks.size() - 1);
						return true;
					}
					else
					{
						LOG_F(ERROR, "Failed to split block for %s!", EdgeName);
					}
				}
				else
				{
					LOG_F(ERROR, "Cannot fix bad %s! Instruction is not inside any basic block in the current routine.", EdgeName);
				}
			}

			return false;
		};

	for (size_t i = 0; i < Routine.BasicBlocks.size(); ++i)
	{
		BlocksToProcess.push(i);
	}

	while (!BlocksToProcess.empty())
	{
		size_t CurrentBlockIdx = BlocksToProcess.front();
		BlocksToProcess.pop();

		// Don't do this as it causes highly annoying issues.
		// Can't be bothered to fix it right now so yeah, just deal with the slightly longer code.
		// 
		//auto& Block = Routine.BasicBlocks[CurrentBlockIdx];

		if (Routine.BasicBlocks[CurrentBlockIdx].Edge.Valid)
		{
			ProcessEdge(Routine.BasicBlocks[CurrentBlockIdx].Edge.BlockAddr, "Edge");
		}
		if (Routine.BasicBlocks[CurrentBlockIdx].ConditionalEdge.Valid)
		{
			ProcessEdge(Routine.BasicBlocks[CurrentBlockIdx].ConditionalEdge.BlockAddr, "ConditionalEdge");
		}
	}

	return true;
}

std::optional<Alcatraz::CFSolver::FlattenedRoutine::BasicBlock> Alcatraz::CFSolver::SplitBlock(FlattenedRoutine::BasicBlock& Block, uint64_t SplitAddress)
{
	std::vector<ZydisDisassembledInstruction> InstructionsBeforeSplit;
	std::vector<ZydisDisassembledInstruction> InstructionsAfterSplit;

	bool Found = false;
	for (const auto& Ins : Block.Instructions)
	{
		if (Ins.runtime_address == SplitAddress)
		{
			Found = true;
		}

		if (Found)
		{
			InstructionsAfterSplit.push_back(Ins);
		}
		else
		{
			InstructionsBeforeSplit.push_back(Ins);
		}
	}

	if (!Found)
	{
		return std::nullopt;
	}

	FlattenedRoutine::BasicBlock NewBlock = {};
	NewBlock.Instructions = InstructionsAfterSplit;
	NewBlock.OriginalAddr = SplitAddress;
	NewBlock.Edge = Block.Edge;
	NewBlock.ConditionalEdge = Block.ConditionalEdge;

	Block.Instructions = InstructionsBeforeSplit;
	Block.ConditionalEdge = {};
	Block.Edge = {};
	Block.Edge.Valid = true;
	Block.Edge.IsSolved = true;
	Block.Edge.BlockAddr = SplitAddress;
	Block.Edge.InstructionAddr = InstructionsBeforeSplit[InstructionsBeforeSplit.size() - 1].runtime_address;

	return NewBlock;
};

std::optional<size_t> Alcatraz::CFSolver::GetBlockIndexFromIns(FlattenedRoutine& Routine, uint64_t Address)
{
	for (size_t i = 0; i < Routine.BasicBlocks.size(); i++)
	{
		auto& Block = Routine.BasicBlocks[i];
		for (auto& Ins : Block.Instructions)
		{
			if (Ins.runtime_address == Address)
			{
				return i;
			}
		}
	}

	return std::nullopt;
}

bool Alcatraz::CFSolver::IsBlockStart(FlattenedRoutine& Routine, uint64_t Address)
{
	for (const auto& Block : Routine.BasicBlocks)
	{
		if (Block.OriginalAddr == Address)
		{
			return true;
		}
	}

	return false;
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

bool Alcatraz::CFSolver::IsDispatcherStart(uint64_t RIP, FlattenedRoutine* OutRoutine)
{
	return IsSolvingDispatcherIndexImpl(RIP, OutRoutine, true);
}

bool Alcatraz::CFSolver::IsSolvingDispatcherIndex(uint64_t RIP, FlattenedRoutine* OutRoutine)
{
	return IsSolvingDispatcherIndexImpl(RIP, OutRoutine, false);
}

bool Alcatraz::CFSolver::IsSolvingDispatcherIndexImpl(uint64_t RIP, FlattenedRoutine* OutRoutine, bool IsDispatcherStart)
{
	ZyanU64 RuntimeAddress = RIP;
	ZydisDisassembledInstruction Ins;

	bool FoundPush = false;
	ZyanU64 PushAddress = 0;
	int DecryptionInsCount = 0;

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

		if (FoundPush)
		{
			if (m_DecryptionMnemonics.count(Ins.info.mnemonic))
			{
				++DecryptionInsCount;
			}
			else
			{
				if (IsDispatcherStart)
				{
					if (DecryptionInsCount >= 10 &&
						Ins.info.mnemonic == ZYDIS_MNEMONIC_CMP &&
						Ins.info.operand_count_visible == 2 &&
						Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
						Ins.operands[0].reg.value == m_State->DispatcherRegister &&
						Ins.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
					{
						if (OutRoutine)
						{
							*OutRoutine = { .OriginalAddr = PushAddress, .ReassembledAddr = 0, .FirstCMPAddr = Ins.runtime_address };
						}

						// We have determined that it is decrypting a dispatcher index.
						//
						return true;
					}
				}
				else
				{
					if (DecryptionInsCount >= 10)
					{
						return true;
					}
				}

				// The instruction is after decrypting an index, but is not a CMP.
				//
				return false;
			}
		}
		else
		{
			if (Ins.info.mnemonic == ZYDIS_MNEMONIC_PUSH &&
				Ins.info.operand_count_visible == 1 &&
				Ins.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				Ins.operands[0].reg.value == ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, m_State->DispatcherRegister))
			{
				FoundPush = true;
				PushAddress = Ins.runtime_address;
			}
			else
			{
				// The instruction we were sent does not begin with decryption of dispatcher index.
				//
				return false;
			}
		}
	}

	return false;
}

bool Alcatraz::CFSolver::SolveDispatcherIndex(uint64_t RIP, uint64_t& Register, uint64_t* OutTotalSize)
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
		if (FixAntiDisasm(RuntimeAddress))
			continue;

		RuntimeAddress += Ins.info.length;

		// Skip ignored mnemonics.
		//
		if (IsIgnoredMnemonic(Ins.info.mnemonic))
		{
			continue;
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
				OutTotalSize += Ins.info.length;
			}
			
			EmulatedCount++;
		}
	}

	// Handler index decryptions should always end with either:
	// 1. cmp reg32, imm - This is for dispatch enters.
	// 2. jmp rel32 - This is for dispatch handlers jumping back to the dispatch table.
	//
	// We will also only return sucess if we emulate more than 5 instructions, this is
	// a fail-safe for edge cases.
	//
	Register = Result.u64;
	return (EmulatedCount >= 5) && (Ins.info.mnemonic == ZYDIS_MNEMONIC_CMP || Ins.info.mnemonic == ZYDIS_MNEMONIC_JMP);
}


bool Alcatraz::CFSolver::FixAntiDisasm(uint64_t RIP)
{
	// This fixes the anti-disassembly trick that Alcatraz uses.
	// It works by placing a JMP (0xE8 0xFF) which jumps one byte ahead of the 0xE8to the 0xFF which is also the opcode for CALL.

	if ((RIP + 1) < m_State->ImageBufferSize)
	{
		if (m_State->ImageBuffer[RIP] == 0xEB && m_State->ImageBuffer[RIP + 1] == 0xFF)
		{
			m_State->ImageBuffer[RIP] = 0x90;
			return true;
		}
	}

	return false;
}

bool Alcatraz::CFSolver::IsCondJump(const ZydisDisassembledInstruction& Ins)
{
	switch (Ins.info.mnemonic)
	{
	case ZYDIS_MNEMONIC_JB:
	case ZYDIS_MNEMONIC_JBE:
	case ZYDIS_MNEMONIC_JCXZ:
	case ZYDIS_MNEMONIC_JECXZ:
	case ZYDIS_MNEMONIC_JKNZD:
	case ZYDIS_MNEMONIC_JKZD:
	case ZYDIS_MNEMONIC_JL:
	case ZYDIS_MNEMONIC_JLE:
	case ZYDIS_MNEMONIC_JNB:
	case ZYDIS_MNEMONIC_JNBE:
	case ZYDIS_MNEMONIC_JNL:
	case ZYDIS_MNEMONIC_JNLE:
	case ZYDIS_MNEMONIC_JNO:
	case ZYDIS_MNEMONIC_JNP:
	case ZYDIS_MNEMONIC_JNS:
	case ZYDIS_MNEMONIC_JNZ:
	case ZYDIS_MNEMONIC_JO:
	case ZYDIS_MNEMONIC_JP:
	case ZYDIS_MNEMONIC_JRCXZ:
	case ZYDIS_MNEMONIC_JS:
	case ZYDIS_MNEMONIC_JZ:
		return true;

	default:
		return false;
	}
}

bool Alcatraz::CFSolver::IsJump(const ZydisDisassembledInstruction& Ins)
{
	return Ins.info.mnemonic == ZYDIS_MNEMONIC_JMP;
}
