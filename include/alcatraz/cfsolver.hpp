#pragma once
#include <alcatraz/context.hpp>
#include <Zydis/Zydis.h>
#include <unordered_set>
#include <vector>

namespace Alcatraz
{
	class CFSolver
	{
	public:
		explicit CFSolver(const std::shared_ptr<AlcatrazState> State)
			: m_State(State) {}

	public:
		bool Solve();

	private:
		bool GatherRoutines();
		bool CreateBasicBlocks();

	private:
		struct FlattenedRoutine
		{
			struct BasicBlock
			{
				struct BlockEdge
				{

				};

				std::vector<ZydisDisassembledInstruction> Instructions;

				uint64_t OriginalAddr = 0;
				uint64_t ReassembledAddr = 0;

				BlockEdge Edge;
				BlockEdge ConditionalEdge;
			};

			std::vector<BasicBlock> BasicBlocks = {};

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
		std::vector<DispatcherBlock> GetDispatcherBlocks(const FlattenedRoutine& Routine);

	private:
		static const inline std::unordered_set<ZydisMnemonic> m_DecryptionMnemonics = {
			ZYDIS_MNEMONIC_MOV, ZYDIS_MNEMONIC_NOT, ZYDIS_MNEMONIC_ADD, ZYDIS_MNEMONIC_XOR, ZYDIS_MNEMONIC_ROL,
			ZYDIS_MNEMONIC_PUSH, ZYDIS_MNEMONIC_PUSHF, ZYDIS_MNEMONIC_POPF
		};
		std::shared_ptr<AlcatrazState> m_State = nullptr;
		std::vector<FlattenedRoutine> m_Routines = {};
	};
}