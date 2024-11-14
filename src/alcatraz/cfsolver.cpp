#include <alcatraz/cfsolver.h>
#include <alcatraz/alcatraz.h>
#include <emulator.h>
#include <loguru.hpp>

#include <array>
#include <queue>
#include <algorithm>
#include <fstream>

bool Alcatraz::CFSolver::Solve(const std::string& OutRoutineList)
{
	return GatherRoutines() && CreateBasicBlocks() && EmitBasicBlocks() && DumpRoutineAddresses(OutRoutineList);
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

			if (IsDispatcherStart(Ins.runtime_address, &CurrentRoutine) && SolveDispatcherIndex(RuntimeAddress, CurrentRoutine.FirstDispatcherIndex))
			{
				m_Routines.push_back(CurrentRoutine);
				RuntimeAddress = CurrentRoutine.FirstCMPAddr;
				CurrentRoutine = {};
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
	uint64_t DeobfSectionStart = m_State->Solver->CreateDeobfuscatedSection(0x10000);
	uint64_t DeobfSectionOffset = 0;

	for (auto& Routine : m_Routines)
	{
		if (!RecursiveBlockEmittion(Routine.FirstDispatcherIndex, Routine.BasicBlocks, DeobfSectionStart, DeobfSectionOffset, Routine.ReassembledAddr))
		{
			LOG_F(ERROR, "Failed to emit basic blocks!");
			continue;
		}

		// Pad 16 empty bytes between each routine.
		//
		m_State->Solver->GrowDeobfuscatedSection(DeobfSectionOffset + 16);
		std::memset(m_State->ImageBuffer.get() + DeobfSectionStart + DeobfSectionOffset, 0, 16);
		DeobfSectionOffset += 16;

		// Patch a JMP from the Alcatraz function to the deobfuscated function.
		//
		ZyanUSize InsLength = ZYDIS_MAX_INSTRUCTION_LENGTH;
		if (!EncodeJump(Routine.OriginalAddr, Routine.ReassembledAddr, InsLength))
		{
			LOG_F(ERROR, "Failed to encode JMP from Alcatraz to Deobf!");
		}
	}

	if (!m_State->Solver->TrimDeobfuscatedSection(DeobfSectionOffset))
	{
		LOG_F(ERROR, "Failed to trim deobfuscated section!");
		return false;
	}

	return true;
}

bool Alcatraz::CFSolver::DumpRoutineAddresses(const std::string& OutRoutineList)
{
	std::ofstream OutFile(OutRoutineList);
	if (!OutFile.is_open())
		return false;

	for (auto& Routine : m_Routines)
	{
		OutFile << "0:0x" << std::hex << std::uppercase << Routine.ReassembledAddr << std::endl;
		OutFile << "1:0x" << std::hex << std::uppercase << Routine.OriginalAddr << std::endl;
	}

	return true;
}


bool Alcatraz::CFSolver::RecursiveBlockEmittion(size_t StartIndex, std::vector<FlattenedRoutine::BasicBlock>& BasicBlocks, uint64_t DeobfSectionStart, uint64_t& DeobfSectionOffset, uint64_t& OutputStartAddress)
{
	std::vector<size_t> PendingConds = {}; // List of indexes into the BasicBlocks array of basic blocks with conditional branches that need emitting.
	std::vector<size_t> FailedConds = {}; // List of indexes that weren't able to be resolved in the PendingConds fix. (Unfollowed control paths)
	size_t CurrentIndex = StartIndex;

	auto BlockScan = [BasicBlocks](uint64_t Address) -> std::optional<size_t>
		{
			for (size_t i = 0; i < BasicBlocks.size(); i++)
			{
				const auto& Block = BasicBlocks[i];
				if (Block.OriginalAddr == Address)
				{
					return i;
				}
			}

			return std::nullopt;
		};
	auto ResolveConditionals = [&]()
		{
			for (const auto& BlockIdx : PendingConds)
			{
				auto& BasicBlock = BasicBlocks[BlockIdx];

				// The conditional control flow instruction should always be the final instruction.
				//
				const auto& CondIns = BasicBlock.Instructions[BasicBlock.Instructions.size() - 1];
				const auto CondTargetBlock = BlockScan(BasicBlock.ConditionalEdge.BlockAddr);
				if (!CondTargetBlock.has_value())
				{
					LOG_F(WARNING, "0x%08X - Conditional edge does not point to a valid basic block! May simply be a conditional jump to another routine.", BasicBlock.OriginalAddr);
					return;
				}

				if (BasicBlocks[CondTargetBlock.value()].ReassembledAddr)
				{
					ZydisEncoderRequest Enc;
					if (ZYAN_FAILED(ZydisEncoderDecodedInstructionToEncoderRequest(&CondIns.info, CondIns.operands, CondIns.info.operand_count_visible, &Enc)))
					{
						LOG_F(ERROR, "Failed to convert instruction to encoder request -> %s", CondIns.text);
						std::exit(1);
					}

					if (Enc.operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
					{
						LOG_F(ERROR, "Unresolved conditional basic block edge does not use IMM for jump -> %s", CondIns.text);
						return;
					}

					// Force a minimum of REL32 branch width to avoid address range issues.
					//
					Enc.branch_type = max(ZYDIS_BRANCH_TYPE_NEAR, Enc.branch_type);
					Enc.branch_width = max(ZYDIS_BRANCH_WIDTH_32, Enc.branch_width);
					Enc.operands[0].imm.u = BasicBlocks[CondTargetBlock.value()].ReassembledAddr;

					ZyanUSize InsLength = BasicBlock.ConditionalEdge.ReassembledInstructionSize;
					if (ZYAN_FAILED(ZydisEncoderEncodeInstructionAbsolute(&Enc, m_State->ImageBuffer.get() + BasicBlock.ConditionalEdge.ReassembledInstructionOffset, &InsLength, BasicBlock.ConditionalEdge.ReassembledInstructionOffset)))
					{
						LOG_F(ERROR, "Failed to encode instruction.");
						std::exit(1);
					}
				}
				else
				{
					// Target basic block has not been emitted yet, this means it is on a conditional
					// only control flow path. Queue the path to be emitted.
					//
					FailedConds.push_back(CondTargetBlock.value());
				}
			}
		};

	while (true)
	{
		auto& BasicBlock = BasicBlocks[CurrentIndex];

		// Handle block re-exploring.
		//
		if (BasicBlock.ReassembledAddr)
		{
			// If we are re-exploring a block we should place a jump to the already
			// emitted block, instead of reemitting the block in an infinite loop.
			//
			m_State->Solver->GrowDeobfuscatedSection(DeobfSectionOffset + ZYDIS_MAX_INSTRUCTION_LENGTH);

			ZyanUSize InsLength = ZYDIS_MAX_INSTRUCTION_LENGTH;
			if (!EncodeJump(DeobfSectionStart + DeobfSectionOffset, BasicBlock.ReassembledAddr, InsLength))
			{
				LOG_F(ERROR, "Failed to encode JMP for looping basic blocks!");
				return false;
			}

			DeobfSectionOffset += InsLength;
			break;
		}

		BasicBlock.ReassembledAddr = DeobfSectionStart + DeobfSectionOffset;
		if (!OutputStartAddress)
		{
			OutputStartAddress = BasicBlock.ReassembledAddr;
		}
		m_State->Solver->GrowDeobfuscatedSection(DeobfSectionOffset + BasicBlock.Instructions.size() * ZYDIS_MAX_INSTRUCTION_LENGTH);

		for (const auto& Ins : BasicBlock.Instructions)
		{
			ZydisEncoderRequest Req;
			if (ZYAN_FAILED(ZydisEncoderDecodedInstructionToEncoderRequest(&Ins.info, Ins.operands, Ins.info.operand_count_visible, &Req)))
			{
				LOG_F(ERROR, "Failed to convert instruction to encoder request -> %s", Ins.text);
				std::exit(1);
			}

			// Force all branching instructions to use a minimum of REL32 branching
			// to avoid address range issues on REL8 and REL16 branches.
			//
			if ((Ins.runtime_address == BasicBlock.Edge.InstructionAddr || Ins.runtime_address == BasicBlock.ConditionalEdge.InstructionAddr) && (IsCondJump(Ins) || IsJump(Ins)))
			{
				Req.branch_type = max(ZYDIS_BRANCH_TYPE_NEAR, Req.branch_type);
				Req.branch_width = max(ZYDIS_BRANCH_WIDTH_32, Req.branch_width);
			}

			// Resolve all relative operands as if instruction was at runtime address 0.
			//
			uint64_t Delta = Ins.runtime_address + Ins.info.length;
			for (int i = 0; i < Ins.info.operand_count_visible; i++)
			{
				auto& Operand = Req.operands[i];
				const auto& FullOperand = Ins.operands[i];

				if (Operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && FullOperand.imm.is_relative)
				{
					Operand.imm.s += Delta;
				}
				else if (Operand.type == ZYDIS_OPERAND_TYPE_MEMORY && Operand.mem.base == ZYDIS_REGISTER_RIP)
				{
					Operand.mem.displacement += Delta;
				}
			}

			// Encode new instruction.
			//
			ZyanUSize ReqSize = ZYDIS_MAX_INSTRUCTION_LENGTH;
			if (ZYAN_FAILED(ZydisEncoderEncodeInstructionAbsolute(&Req, m_State->ImageBuffer.get() + DeobfSectionStart + DeobfSectionOffset, &ReqSize, DeobfSectionStart + DeobfSectionOffset)))
			{
				LOG_F(ERROR, "Failed to encode instruction.");
				std::exit(1);
			}

			if (BasicBlock.ConditionalEdge.Valid && Ins.runtime_address == BasicBlock.ConditionalEdge.InstructionAddr)
			{
				BasicBlock.ConditionalEdge.ReassembledInstructionSize = ReqSize;
				BasicBlock.ConditionalEdge.ReassembledInstructionOffset = DeobfSectionStart + DeobfSectionOffset;
				BasicBlock.ConditionalEdge.EdgeIns = Req;
			}

			// Technically not needed.
			//
			if (BasicBlock.Edge.Valid && Ins.runtime_address == BasicBlock.Edge.InstructionAddr)
			{
				BasicBlock.Edge.ReassembledInstructionSize = ReqSize;
				BasicBlock.Edge.ReassembledInstructionOffset = DeobfSectionStart + DeobfSectionOffset;
				BasicBlock.Edge.EdgeIns = Req;
			}

			DeobfSectionOffset += ReqSize;
		}

		if (BasicBlock.ConditionalEdge.Valid)
		{
			PendingConds.push_back(CurrentIndex);
		}

		if (BasicBlock.Edge.Valid && BasicBlock.Edge.BlockAddr >= m_State->AlcatrazSection.VirtualAddress)
		{
			const auto NextIdx = BlockScan(BasicBlock.Edge.BlockAddr);
			if (NextIdx.has_value())
			{
				CurrentIndex = NextIdx.value();
			}
			else
			{
				LOG_F(ERROR, "Failed to find unconditional edge corresponding basic block! (0x%08X)", BasicBlock.Edge.BlockAddr);
				break;
			}
		}
		else
		{
			// No unconditional edge, we have reached the end of this control flow path.
			//
			break;
		}
	}

	ResolveConditionals();
	while (!FailedConds.empty())
	{
		for (const auto& BlockIdx : FailedConds)
		{
			RecursiveBlockEmittion(BlockIdx, BasicBlocks, DeobfSectionStart, DeobfSectionOffset, OutputStartAddress);
		}
		FailedConds.clear();
		ResolveConditionals();
	}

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

				bool PushIns = true;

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
						// This is to fix an issue in some code where there is a JMP
						// to another function that is also obfuscated by Alcatraz.
						//
						if (!IsDispatcherStart(CurrentBlock.Edge.BlockAddr))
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
						else
						{
							// We have to push the JMP instruction and create no edge
							// otherwise we will end up compiling an edge to DispatcherBlocks[0].
							//
							CurrentBlock.Edge = {};
							BlockCompleted();
						}
					}

					// Could cause issues later, most likely not though.
					//
					if (JumpRIP >= m_State->AlcatrazSection.VirtualAddress)
					{
						//PushIns = false;
					}
				}

				BlockCompleted(PushIns);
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
						if (!IsDispatcherStart(CurrentBlock.ConditionalEdge.BlockAddr))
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
						else
						{
							// We have to push the JMP instruction and create no edge
							// otherwise we will end up compiling an edge to DispatcherBlocks[0].
							//
							CurrentBlock.ConditionalEdge = {};
						}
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
					ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, Ins.operands[0].reg.value) == m_State->DispatcherRegister &&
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
					ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, Ins.operands[0].reg.value) == m_State->DispatcherRegister)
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
			LOG_F(ERROR, "Missing dispatcher block index between %lld and %lld", Result[i - 1].Index, Result[i].Index);
			return {};
		}
	}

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
						ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, Ins.operands[0].reg.value) == m_State->DispatcherRegister &&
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
				ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, Ins.operands[0].reg.value) == m_State->DispatcherRegister)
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

bool Alcatraz::CFSolver::EncodeJump(uint64_t RuntimeAddress, uint64_t JumpAddress, ZyanUSize& InsLength)
{
	ZydisEncoderRequest Jmp = {};
	Jmp.mnemonic = ZYDIS_MNEMONIC_JMP;
	Jmp.operand_count = 1;
	Jmp.operands[0].type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
	Jmp.operands[0].imm.u = JumpAddress;

	return ZYAN_SUCCESS(ZydisEncoderEncodeInstructionAbsolute(&Jmp, m_State->ImageBuffer.get() + RuntimeAddress, &InsLength, RuntimeAddress));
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
