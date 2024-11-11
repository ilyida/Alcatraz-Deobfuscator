#include <alcatraz/alcatraz.h>
#include <loguru.hpp>

#include <fstream>

#define ALIGN(value, alignment) (((value) + alignment - 1) & ~(alignment - 1))

Alcatraz::Solver::Solver(const std::string& FilePath)
{
	m_State = std::make_shared<AlcatrazState>();
	m_State->Solver = this;
	m_CFSolver = std::make_unique<CFSolver>(m_State);
	m_MutationSolver = std::make_unique<MutationSolver>(m_State);
	m_Valid = LoadImageFromDisk(FilePath);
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
		OutFile.seekp(Section->PointerToRawData, std::ios::beg);
		OutFile.write(reinterpret_cast<char*>(m_State->ImageBuffer.get() + Section->VirtualAddress), Section->SizeOfRawData);
	}

	OutFile.close();
	return true;
}

bool Alcatraz::Solver::Solve(const std::string& OutRoutineList)
{
	std::optional<IMAGE_SECTION_HEADER> AlcatrazSection = GetAlcatrazSection();
	if (!AlcatrazSection.has_value())
	{
		LOG_F(ERROR, "Failed to find Alcatraz section!");
		return false;
	}
	LOG_F(INFO, "Found Alcatraz section -> %s", AlcatrazSection.value().Name);

	ZydisRegister DispatcherRegister = GetDispatcherRegister(AlcatrazSection.value());
	if (DispatcherRegister == ZYDIS_REGISTER_NONE)
	{
		LOG_F(ERROR, "Failed to find Alcatraz dispatcher register!");
		return false;
	}
	LOG_F(INFO, "Found Alcatraz dispatcher register -> %s", ZydisRegisterGetString(DispatcherRegister));

	m_State->AlcatrazSection = AlcatrazSection.value();
	m_State->DispatcherRegister = DispatcherRegister;

	bool Result = m_CFSolver->Solve(OutRoutineList) && m_MutationSolver->Solve();

	LOG_F(INFO, "LEA mutation count -> %lld", m_State->Stats.LeaMutationCount);
	LOG_F(INFO, "ADD mutation count -> %lld", m_State->Stats.AddMutationCount);
	LOG_F(INFO, "MOV IMM mutation count -> %lld", m_State->Stats.MovImmMutationCount);

	return Result;
}


uint64_t Alcatraz::Solver::CreateDeobfuscatedSection(size_t Size)
{
	PIMAGE_NT_HEADERS64 NtHeaders = GetNtHeaders();
	if (!NtHeaders)
	{
		return 0;
	}

	Size = ALIGN(Size, NtHeaders->OptionalHeader.FileAlignment);
	uint32_t VirtualSize = ALIGN(Size, NtHeaders->OptionalHeader.SectionAlignment);

	PIMAGE_SECTION_HEADER SectionHeader = IMAGE_FIRST_SECTION(NtHeaders);
	PIMAGE_SECTION_HEADER LastSection = &SectionHeader[NtHeaders->FileHeader.NumberOfSections - 1];
	PIMAGE_SECTION_HEADER NewSection = &SectionHeader[NtHeaders->FileHeader.NumberOfSections];

	std::strcpy(reinterpret_cast<char*>(&NewSection->Name), ".deobf");
	NewSection->Misc.VirtualSize = VirtualSize;
	NewSection->VirtualAddress = ALIGN(LastSection->VirtualAddress + LastSection->Misc.VirtualSize, NtHeaders->OptionalHeader.SectionAlignment);
	NewSection->SizeOfRawData = Size;
	NewSection->PointerToRawData = ALIGN(LastSection->PointerToRawData + LastSection->SizeOfRawData, NtHeaders->OptionalHeader.FileAlignment);
	NewSection->PointerToRelocations = 0;
	NewSection->PointerToLinenumbers = 0;
	NewSection->NumberOfRelocations = 0;
	NewSection->NumberOfLinenumbers = 0;
	NewSection->Characteristics = (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);

	NtHeaders->FileHeader.NumberOfSections++;
	NtHeaders->OptionalHeader.SizeOfImage = NewSection->VirtualAddress + NewSection->Misc.VirtualSize;
	NtHeaders->OptionalHeader.SizeOfHeaders = ALIGN(NtHeaders->OptionalHeader.SizeOfHeaders + sizeof(IMAGE_SECTION_HEADER), NtHeaders->OptionalHeader.FileAlignment);

	uint64_t OutVirtualAddress = NewSection->VirtualAddress;
	ResizeImageBuffer(NewSection->VirtualAddress + NewSection->Misc.VirtualSize);

	m_CreatedDeobfuscatedSection = true;
	return OutVirtualAddress;
}

bool Alcatraz::Solver::GrowDeobfuscatedSection(size_t RequiredSize)
{
	PIMAGE_SECTION_HEADER DeobfuscatedSection = GetDeobfuscatedSection();
	if (!DeobfuscatedSection)
	{
		return false;
	}

	if (DeobfuscatedSection->Misc.VirtualSize >= RequiredSize)
	{
		return true;
	}

	RequiredSize = ALIGN(RequiredSize, 0x100000);
	return ResizeDeobfuscatedSection(RequiredSize);
}

bool Alcatraz::Solver::TrimDeobfuscatedSection(size_t TrimmedSize)
{
	return ResizeDeobfuscatedSection(TrimmedSize);
}

PIMAGE_SECTION_HEADER Alcatraz::Solver::GetDeobfuscatedSection()
{
	if (!m_CreatedDeobfuscatedSection)
	{
		return nullptr;
	}

	PIMAGE_NT_HEADERS64 NtHeaders = GetNtHeaders();
	if (!NtHeaders)
	{
		return nullptr;
	}

	PIMAGE_SECTION_HEADER SectionHeader = IMAGE_FIRST_SECTION(NtHeaders);
	return &SectionHeader[NtHeaders->FileHeader.NumberOfSections - 1];
}


bool Alcatraz::Solver::ResizeDeobfuscatedSection(size_t Size)
{
	PIMAGE_NT_HEADERS64 NtHeaders = GetNtHeaders();
	if (!NtHeaders)
	{
		return false;
	}

	PIMAGE_SECTION_HEADER DeobfuscatedSection = GetDeobfuscatedSection();
	if (!DeobfuscatedSection)
	{
		return false;
	}

	Size = ALIGN(Size, NtHeaders->OptionalHeader.FileAlignment);
	uint32_t VirtualSize = ALIGN(Size, NtHeaders->OptionalHeader.SectionAlignment);

	DeobfuscatedSection->Misc.VirtualSize = VirtualSize;
	DeobfuscatedSection->SizeOfRawData = Size;
	NtHeaders->OptionalHeader.SizeOfImage = DeobfuscatedSection->VirtualAddress + DeobfuscatedSection->Misc.VirtualSize;

	ResizeImageBuffer(DeobfuscatedSection->VirtualAddress + DeobfuscatedSection->Misc.VirtualSize);
	return true;
}

void Alcatraz::Solver::ResizeImageBuffer(size_t NewSize)
{
	if (NewSize == 0)
	{
		m_State->ImageBuffer.reset();
		m_State->ImageBufferSize = 0;
		return;
	}
	else if (NewSize == m_State->ImageBufferSize)
	{
		return;
	}

	auto NewBuffer = std::shared_ptr<uint8_t[]>(
		new uint8_t[NewSize],
		std::default_delete<uint8_t[]>()
	);

	if (m_State->ImageBuffer && m_State->ImageBufferSize > 0)
	{
		size_t CopySize = min(m_State->ImageBufferSize, NewSize);
		std::memcpy(NewBuffer.get(), m_State->ImageBuffer.get(), CopySize);
	}

	m_State->ImageBuffer = std::move(NewBuffer);
	m_State->ImageBufferSize = NewSize;
}

ZydisDisassembledInstruction Alcatraz::Solver::DisassembleIns(uint64_t RuntimeAddress)
{
	ZydisDisassembledInstruction Ins;

	if (ZYAN_SUCCESS(ZydisDisassembleIntel(
		ZYDIS_MACHINE_MODE_LONG_64,
		RuntimeAddress,
		m_State->ImageBuffer.get() + RuntimeAddress,
		m_State->ImageBufferSize - RuntimeAddress,
		&Ins)))
	{
		return Ins;
	}

	return {};
}

PIMAGE_NT_HEADERS64 Alcatraz::Solver::GetNtHeaders()
{
	PIMAGE_DOS_HEADER DosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(m_State->ImageBuffer.get());
	if (DosHeader->e_magic != IMAGE_DOS_SIGNATURE)
		return nullptr;

	PIMAGE_NT_HEADERS64 NtHeaders = reinterpret_cast<PIMAGE_NT_HEADERS64>(m_State->ImageBuffer.get() + DosHeader->e_lfanew);
	if (NtHeaders->Signature != IMAGE_NT_SIGNATURE)
		return nullptr;

	return NtHeaders;
}


ZydisRegister Alcatraz::Solver::GetAlcatrazJumpPushReg(const IMAGE_SECTION_HEADER& AlcatrazSection, const IMAGE_SECTION_HEADER& CurrentSection)
{
	ZyanU64 RuntimeAddress = CurrentSection.VirtualAddress;
	ZyanU64 MaxAddress = CurrentSection.VirtualAddress + CurrentSection.Misc.VirtualSize;
	ZydisDisassembledInstruction Ins;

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

			if ((Ins.operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY && Ins.operands[0].mem.base == ZYDIS_REGISTER_RIP) ||
				(Ins.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && Ins.operands[0].imm.is_relative))
			{
				ZyanU64 JumpRIP = 0;
				if (ZYAN_FAILED(ZydisCalcAbsoluteAddress(&Ins.info, &Ins.operands[0], Ins.runtime_address, &JumpRIP)))
				{
					LOG_F(ERROR, "Failed to resolve jump while searching for dispatcher register.");
					std::exit(1);
				}

				if (JumpRIP >= AlcatrazSection.VirtualAddress &&
					JumpRIP < (AlcatrazSection.VirtualAddress + AlcatrazSection.Misc.VirtualSize))
				{
					ZydisDisassembledInstruction JumpIns = DisassembleIns(JumpRIP);
					if (JumpIns.info.mnemonic == ZYDIS_MNEMONIC_PUSH &&
						JumpIns.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER)
					{
						return JumpIns.operands[0].reg.value;
					}
				}
			}
		}
		else
		{
			++RuntimeAddress;
		}
	}

	return ZYDIS_REGISTER_NONE;
}

std::optional<IMAGE_SECTION_HEADER> Alcatraz::Solver::GetAlcatrazSection()
{
	PIMAGE_NT_HEADERS64 NtHeaders = GetNtHeaders();
	if (!NtHeaders)
	{
		return std::nullopt;
	}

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

ZydisRegister Alcatraz::Solver::GetDispatcherRegister(const IMAGE_SECTION_HEADER& AlcatrazSection)
{
	PIMAGE_NT_HEADERS64 NtHeaders = GetNtHeaders();
	if (!NtHeaders)
	{
		return ZYDIS_REGISTER_NONE;
	}

	PIMAGE_SECTION_HEADER SectionHeaders = IMAGE_FIRST_SECTION(NtHeaders);
	for (WORD SectIdx = 0; SectIdx < NtHeaders->FileHeader.NumberOfSections; SectIdx++)
	{
		PIMAGE_SECTION_HEADER Section = &SectionHeaders[SectIdx];
		if (Section->VirtualAddress != AlcatrazSection.VirtualAddress &&
			Section->Characteristics & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE))
		{
			ZydisRegister Result = GetAlcatrazJumpPushReg(AlcatrazSection, *Section);
			if (Result != ZYDIS_REGISTER_NONE)
			{
				return Result;
			}
		}
	}

	return ZYDIS_REGISTER_NONE;
}
