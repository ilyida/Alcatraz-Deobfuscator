#include <loguru.hpp>
#include <argparse/argparse.hpp>
#include <alcatraz/alcatraz.hpp>

void ParseArgs(int argc, char* argv[], argparse::ArgumentParser& args)
{
	args.add_argument("-if", "-infile").required();
	args.add_argument("-of", "-outfile").required();
	args.add_argument("-sn", "-sectionname").required().default_value(".0EZAC");

	try {
		args.parse_args(argc, argv);
	}
	catch (const std::exception& err) {
		std::cerr << err.what() << std::endl;
		std::cerr << args;
		std::exit(1);
	}
}
void InitLoguru(int argc, char* argv[])
{
	loguru::g_preamble_thread = false;
	loguru::g_preamble_date = false;
	loguru::g_preamble_time = false;
	loguru::init(argc, argv);
}

int main(int argc, char* argv[])
{
	argparse::ArgumentParser args("EZFN-Deobfuscator");
	ParseArgs(argc, argv, args);
	InitLoguru(argc, argv);

	const std::string InFilePath = args.get("-if");
	const std::string OutFilePath = args.get("-of");
	const std::string SectionName = args.get("-sn");

	Alcatraz::Solver Solver(InFilePath);
	if (!Solver.IsValid())
	{
		LOG_F(ERROR, "Failed to load image!");
		std::exit(1);
	}
	LOG_F(INFO, "Loaded image.");

	if (!Solver.Solve(SectionName, ZYDIS_REGISTER_EAX))
	{
		LOG_F(ERROR, "Failed to solve image!");
		std::exit(1);
	}
	LOG_F(INFO, "Solved image.");

	if (!Solver.SaveImage(OutFilePath))
	{
		LOG_F(ERROR, "Failed to save image!");
		std::exit(1);
	}
	LOG_F(INFO, "Saved image.");

	LOG_F(INFO, "Finished.");
	return 0;
}