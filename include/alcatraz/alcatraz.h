#pragma once
#include <Windows.h>

#include <optional>
#include <string>

#include <alcatraz/cfsolver.h>
#include <alcatraz/mutation.h>
#include <alcatraz/context.h>

namespace Alcatraz
{
	class Solver
	{
	public:
		explicit Solver(const std::string& FilePath);

	public:
		bool LoadImageFromDisk(const std::string& FilePath);
		bool SaveImage(const std::string& FilePath);
		bool Solve(const std::string& OutRoutineList);

	public:
		uint64_t CreateDeobfuscatedSection(size_t Size);
		bool GrowDeobfuscatedSection(size_t RequiredSize);
		bool TrimDeobfuscatedSection(size_t TrimmedSize);
		PIMAGE_SECTION_HEADER GetDeobfuscatedSection();

	private:
		bool ResizeDeobfuscatedSection(size_t Size);
		void ResizeImageBuffer(size_t NewSize);
		ZydisDisassembledInstruction DisassembleIns(uint64_t RuntimeAddress);
		PIMAGE_NT_HEADERS64 GetNtHeaders();

	private:
		ZydisRegister GetAlcatrazJumpPushReg(const IMAGE_SECTION_HEADER& AlcatrazSection, const IMAGE_SECTION_HEADER& CurrentSection);
		std::optional<IMAGE_SECTION_HEADER> GetAlcatrazSection();
		ZydisRegister GetDispatcherRegister(const IMAGE_SECTION_HEADER& AlcatrazSection);

	public:
		bool IsValid() { return m_Valid; }

	private:
		// State data.
		//
		std::shared_ptr<AlcatrazState> m_State = nullptr;
		bool m_Valid = false;
		bool m_CreatedDeobfuscatedSection = false;

		// Constructor initialized data.
		//
		std::unique_ptr<CFSolver> m_CFSolver = nullptr;
		std::unique_ptr<MutationSolver> m_MutationSolver = nullptr;
	};
}
