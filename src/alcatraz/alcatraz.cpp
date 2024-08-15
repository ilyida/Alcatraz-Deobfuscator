#include <alcatraz/alcatraz.hpp>

AlcatrazSolver::AlcatrazSolver(const std::string& FilePath)
{
	m_Valid = LoadImageFromDisk(FilePath);
}

bool AlcatrazSolver::LoadImageFromDisk(const std::string& FilePath)
{
	// We cannot load another image after already loading one.
	//
	if (m_Valid)
		return false;

	return true;
}
bool AlcatrazSolver::SaveImageToDisk()
{
	return true;
}