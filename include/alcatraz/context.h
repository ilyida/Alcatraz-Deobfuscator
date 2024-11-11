#pragma once
#include <Zydis/Zydis.h>
#include <Windows.h>
#include <memory>

namespace Alcatraz
{
	struct AlcatrazStats
	{
		size_t LeaMutationCount = 0;
		size_t AddMutationCount = 0;
		size_t MovImmMutationCount = 0;
	};

	struct AlcatrazState
	{
		// Main class.
		//
		class Solver* Solver = nullptr;

		// Image buffer.
		//
		std::shared_ptr<uint8_t[]> ImageBuffer = nullptr;
		size_t ImageBufferSize = 0;

		// Alcatraz data.
		//
		IMAGE_SECTION_HEADER AlcatrazSection = {};
		ZydisRegister DispatcherRegister = {};

		// Stats.
		//
		AlcatrazStats Stats = {};
	};
}
