#pragma once
#include <memory>
#include <string>

class AlcatrazSolver
{
public:
	AlcatrazSolver(const std::string& FilePath);

public:
	bool LoadImageFromDisk(const std::string& FilePath);
	bool SaveImageToDisk();

public:
	bool IsValid() { return m_Valid; }

private:
	// State data.
	//
	bool m_Valid = false;

	// Loaded image data.
	//
	std::unique_ptr<uint8_t[]> m_ImageBuffer = nullptr;
	size_t m_ImageBufferSize = 0;
};