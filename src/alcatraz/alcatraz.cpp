#include <alcatraz/alcatraz.h>
#include <loguru.hpp>

#include <fstream>

Alcatraz::Solver::Solver(const std::string& FilePath)
{
	m_State = std::make_shared<AlcatrazState>();
	m_Valid = LoadImageFromDisk(FilePath);

	m_CFSolver = std::make_unique<CFSolver>(m_State);
}


bool Alcatraz::Solver::LoadImageFromDisk(const std::string& FilePath)
{
	// We can only load 1 image.
	//
	if (m_Valid)
		return false;

	std::ifstream InFile(FilePath, std::ios::binary);
	if (!InFile.is_open())
		return false;

	IMAGE_DOS_HEADER DosHeader = {};
	InFile.read(reinterpret_cast<char*>(&DosHeader), sizeof(DosHeader));
	if (DosHeader.e_magic != IMAGE_DOS_SIGNATURE)
		return false;

	IMAGE_NT_HEADERS64 NtHeaders = {};
	InFile.seekg(DosHeader.e_lfanew, std::ios::beg);
	InFile.read(reinterpret_cast<char*>(&NtHeaders), sizeof(NtHeaders));
	if (NtHeaders.Signature != IMAGE_NT_SIGNATURE)
		return false;

	// OptionalHeader.SizeOfImage is the total virtual size of the image, not size on disk.
	//
	m_State->ImageBufferSize = NtHeaders.OptionalHeader.SizeOfImage;
	m_State->ImageBuffer = std::make_unique<uint8_t[]>(m_State->ImageBufferSize);
	
	// Copy the headers.
	//
	InFile.seekg(0, std::ios::beg);
	InFile.read(reinterpret_cast<char*>(m_State->ImageBuffer.get()), NtHeaders.OptionalHeader.SizeOfHeaders);

	// Copy every section, mapping from disk layout to virtual layout.
	//
	PIMAGE_SECTION_HEADER SectionHeaders = IMAGE_FIRST_SECTION(reinterpret_cast<PIMAGE_NT_HEADERS64>(m_State->ImageBuffer.get() + DosHeader.e_lfanew));
	for (WORD SectIdx = 0; SectIdx < NtHeaders.FileHeader.NumberOfSections; SectIdx++)
	{
		PIMAGE_SECTION_HEADER Section = &SectionHeaders[SectIdx];
		LOG_F(INFO, "(LOAD) Found section -> %s", Section->Name);

		InFile.seekg(Section->PointerToRawData, std::ios::beg);
		InFile.read(reinterpret_cast<char*>(m_State->ImageBuffer.get() + Section->VirtualAddress), Section->SizeOfRawData);
	}

	InFile.close();
	return true;
}

bool Alcatraz::Solver::SaveImage(const std::string& FilePath)
{
	// We can't save if we have not loaded an image.
	//
	if (!m_Valid)
		return false;

	std::ofstream OutFile(FilePath, std::ios::binary);
	if (!OutFile.is_open())
		return false;
	
	PIMAGE_DOS_HEADER DosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(m_State->ImageBuffer.get());
	if (DosHeader->e_magic != IMAGE_DOS_SIGNATURE)
		return false;

	PIMAGE_NT_HEADERS64 NtHeaders = reinterpret_cast<PIMAGE_NT_HEADERS64>(m_State->ImageBuffer.get() + DosHeader->e_lfanew);
	if (NtHeaders->Signature != IMAGE_NT_SIGNATURE)
		return false;

	// Copy the headers.
	//
	OutFile.seekp(0, std::ios::beg);
	OutFile.write(reinterpret_cast<char*>(m_State->ImageBuffer.get()), NtHeaders->OptionalHeader.SizeOfHeaders);

	// Copy every section, formatting from virtual layout to disk layout.
	//
	PIMAGE_SECTION_HEADER SectionHeaders = IMAGE_FIRST_SECTION(NtHeaders);
	for (WORD SectIdx = 0; SectIdx < NtHeaders->FileHeader.NumberOfSections; SectIdx++)
	{
		PIMAGE_SECTION_HEADER Section = &SectionHeaders[SectIdx];
		LOG_F(INFO, "(SAVE) Found section -> %s (0x%04X)", Section->Name, Section->PointerToRawData);

		OutFile.seekp(Section->PointerToRawData, std::ios::beg);
		OutFile.write(reinterpret_cast<char*>(m_State->ImageBuffer.get() + Section->VirtualAddress), Section->SizeOfRawData);
	}

	OutFile.close();
	return true;
}


bool Alcatraz::Solver::Solve(ZydisRegister DispatcherRegister)
{
	std::optional<IMAGE_SECTION_HEADER> AlcatrazSection = GetAlcatrazSection();
	if (!AlcatrazSection.has_value())
		return false;

	LOG_F(INFO, "Found Alcatraz section -> %s", AlcatrazSection.value().Name);

	m_State->AlcatrazSection = AlcatrazSection.value();
	m_State->DispatcherRegister = DispatcherRegister;

	return m_CFSolver->Solve();
}


std::optional<IMAGE_SECTION_HEADER> Alcatraz::Solver::GetAlcatrazSection()
{
	PIMAGE_DOS_HEADER DosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(m_State->ImageBuffer.get());
	if (DosHeader->e_magic != IMAGE_DOS_SIGNATURE)
		return std::nullopt;

	PIMAGE_NT_HEADERS64 NtHeaders = reinterpret_cast<PIMAGE_NT_HEADERS64>(m_State->ImageBuffer.get() + DosHeader->e_lfanew);
	if (NtHeaders->Signature != IMAGE_NT_SIGNATURE)
		return std::nullopt;

	PIMAGE_SECTION_HEADER LastExecutableSection = nullptr;
	PIMAGE_SECTION_HEADER SectionHeaders = IMAGE_FIRST_SECTION(NtHeaders);
	for (WORD SectIdx = 0; SectIdx < NtHeaders->FileHeader.NumberOfSections; SectIdx++)
	{
		PIMAGE_SECTION_HEADER Section = &SectionHeaders[SectIdx];
		if (Section->Characteristics == (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE))
		{
			LastExecutableSection = Section;
		}
	}

	if (LastExecutableSection)
	{
		return *LastExecutableSection;
	}

	return std::nullopt;
}
