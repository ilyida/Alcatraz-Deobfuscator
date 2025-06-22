import idaapi
import ida_bytes
import idc
import ida_kernwin

def CreateSubroutines(FilePath, BaseAddress):
    try:
        with open(FilePath, "r") as file:
            lines = [line.strip() for line in file if line.strip()]

        FuncCounter = 0

        for line in lines:
            try:
                TypeAndAddress = line.split(":")
                if len(TypeAndAddress) != 2:
                    print(f"Invalid line format: {line}")
                    continue

                FuncType = TypeAndAddress[0]
                Address = TypeAndAddress[1]

                AddressInt = int(Address, 16) + BaseAddress
                ida_bytes.del_items(AddressInt, ida_bytes.DELIT_SIMPLE, 1)

                if idc.add_func(AddressInt):
                    # Only name functions if they are type 0.
                    if FuncType == "0":
                        FuncName = f"alcatraz_{FuncCounter}"
                        if idaapi.set_name(AddressInt, FuncName):
                            FuncCounter += 1
                        else:
                            print(f"Failed to name subroutine at {hex(AddressInt)}")
                else:
                    print(f"Failed to create subroutine at {hex(AddressInt)}")

            except ValueError:
                print(f"Invalid address format: {line}")
            except Exception as e:
                print(f"Error processing line {line}: {e}")

    except FileNotFoundError:
        print(f"File not found: {FilePath}")
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    FilePath = ida_kernwin.ask_file(0, "*.txt", "Select the address list file")
    
    if FilePath:
        CreateSubroutines(FilePath, idaapi.get_imagebase())
    else:
        print("No file selected.")
