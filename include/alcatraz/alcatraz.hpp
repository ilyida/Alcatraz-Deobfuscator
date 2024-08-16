#pragma once
#include <Windows.h>

#include <optional>
#include <string>

#include <alcatraz/cfsolver.hpp>
#include <alcatraz/context.hpp>

namespace Alcatraz
{
	class Solver
	{
	public:
		explicit Solver(const std::string& FilePath);

	public:
		bool LoadImageFromDisk(const std::string& FilePath);
		bool SaveImage(const std::string& FilePath);

	public:
		bool Solve(const std::string& AlcatrazSectionName, ZydisRegister DispatcherRegister);

	private:
		std::optional<IMAGE_SECTION_HEADER> GetSectionByName(const std::string& SectionName);

	public:
		bool IsValid() { return m_Valid; }

	private:
		// State data.
		//
		std::shared_ptr<AlcatrazState> m_State = nullptr;
		bool m_Valid = false;

		// Constructor initialized data.
		//
		std::unique_ptr<CFSolver> m_CFSolver = nullptr;
	};
}