#pragma once
#include <Zydis/Zydis.h>
#include <Windows.h>
#include <memory>

namespace Alcatraz
{
	struct AlcatrazState
	{
		std::shared_ptr<uint8_t[]> ImageBuffer = nullptr;
		size_t ImageBufferSize = 0;
		IMAGE_SECTION_HEADER AlcatrazSection = {};
		ZydisRegister DispatcherRegister = {};
	};
}
