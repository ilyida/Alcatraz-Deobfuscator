#pragma once
#include <alcatraz/context.h>
#include <Zydis/Zydis.h>
#include <unordered_set>
#include <optional>
#include <vector>
#include <string>

namespace Alcatraz
{
	class CFSolver
	{
	public:
		explicit CFSolver(const std::shared_ptr<AlcatrazState> State)
			: m_State(State) {}

	public:
		bool Solve(const std::string& OutRoutineList);

	private:
		bool GatherRoutines();
		bool CreateBasicBlocks();
		bool EmitBasicBlocks();
		bool DumpRoutineAddresses(const std::string& OutRoutineList);

	private:
		struct FlattenedRoutine
		{
			struct BlockEdge
			{
				bool Valid = false;
				bool IsSolved = false;
				uint64_t InstructionAddr = 0;	// The address of the instruction that begins the edge.
				uint64_t BlockAddr = 0;			// The address of the edge block.
				//uint64_t ReassembledAddr = 0;	// The address in the unflattened section for the block.
				uint64_t ReassembledInstructionSize = 0; // The size of the instruction at InstructionAddr in the reassembled block.
				uint64_t ReassembledInstructionOffset = 0;
				ZydisEncoderRequest EdgeIns = {};
			};

			struct BasicBlock
			{
				std::vector<ZydisDisassembledInstruction> Instructions = {};

				uint64_t OriginalAddr = 0;
				uint64_t ReassembledAddr = 0;

				// We do not support jump tables yet, so hopefully
				// there are no jump tables.

				BlockEdge Edge = {};
				BlockEdge ConditionalEdge = {};
			};

			std::vector<BasicBlock> BasicBlocks = {};

			size_t FirstDispatcherIndex = 0;

			uint64_t OriginalAddr = 0;
			uint64_t ReassembledAddr = 0;
			uint64_t FirstCMPAddr = 0;
		};
		struct DispatcherBlock
		{
			uint64_t Index;
			uint64_t Address;
		};

	private:
		bool RecursiveBlockEmittion(size_t StartIndex, std::vector<FlattenedRoutine::BasicBlock>& BasicBlocks, uint64_t DeobfSectionStart, uint64_t& DeobfSectionOffset, uint64_t& OutputStartAddress);
		bool AssembleBasicBlocks(FlattenedRoutine& Routine);
		bool FixBasicBlocks(FlattenedRoutine& Routine);
		std::optional<FlattenedRoutine::BasicBlock> SplitBlock(FlattenedRoutine::BasicBlock& Block, uint64_t SplitAddress);
		std::optional<size_t> GetBlockIndexFromIns(FlattenedRoutine& Routine, uint64_t Address);
		bool IsBlockStart(FlattenedRoutine& Routine, uint64_t Address);

	private:
		std::vector<DispatcherBlock> GetDispatcherBlocks(const FlattenedRoutine& Routine);
		bool IsDispatcherStart(uint64_t RIP, FlattenedRoutine* OutRoutine = nullptr);
		bool IsSolvingDispatcherIndex(uint64_t RIP, FlattenedRoutine* OutRoutine = nullptr);
		bool IsSolvingDispatcherIndexImpl(uint64_t RIP, FlattenedRoutine* OutRoutine, bool IsDispatcherStart);
		bool SolveDispatcherIndex(uint64_t RIP, uint64_t& Register, uint64_t* OutTotalSize = nullptr);

	private:
		bool FixAntiDisasm(uint64_t RIP);
		bool EncodeJump(uint64_t RuntimeAddress, uint64_t JumpAddress, ZyanUSize& InsLength);
		bool IsCondJump(const ZydisDisassembledInstruction& Ins);
		bool IsJump(const ZydisDisassembledInstruction& Ins);

	private:
		static const inline std::unordered_set<ZydisMnemonic> m_DecryptionMnemonics = {
			ZYDIS_MNEMONIC_MOV, ZYDIS_MNEMONIC_NOT, ZYDIS_MNEMONIC_ADD, ZYDIS_MNEMONIC_XOR, ZYDIS_MNEMONIC_ROL,
			ZYDIS_MNEMONIC_PUSH, ZYDIS_MNEMONIC_PUSHF, ZYDIS_MNEMONIC_POPF
		};
		std::shared_ptr<AlcatrazState> m_State = nullptr;
		std::vector<FlattenedRoutine> m_Routines = {};
	};
}
