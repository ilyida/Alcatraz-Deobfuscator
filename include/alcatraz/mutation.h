#pragma once
#include <alcatraz/context.h>
#include <Zydis/Zydis.h>
#include <unordered_set>
#include <optional>
#include <vector>
#include <string>
#include <array>

namespace Alcatraz
{
	class MutationSolver
	{
	public:
		explicit MutationSolver(const std::shared_ptr<AlcatrazState> State)
			: m_State(State) {}

	public:
		bool Solve();

	private:
		bool SolveLeaMutation();
		bool SolveAddMutation();
		bool SolveMovImmMutation();

	private:
		ZydisRegister IsSolvingImm(uint64_t RIP);
		bool SolveImmMutation(uint64_t RIP, ZydisRegister TargetReg, uint64_t& Register, uint64_t* OutTotalSize);

	private:
		static const inline std::unordered_set<ZydisMnemonic> m_DecryptionMnemonics = {
			ZYDIS_MNEMONIC_MOV, ZYDIS_MNEMONIC_NOT, ZYDIS_MNEMONIC_ADD, ZYDIS_MNEMONIC_XOR, ZYDIS_MNEMONIC_ROL,
			ZYDIS_MNEMONIC_PUSHF, ZYDIS_MNEMONIC_POPF
		};
		std::shared_ptr<AlcatrazState> m_State = nullptr;
	};
}
