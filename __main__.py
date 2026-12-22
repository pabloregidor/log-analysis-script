from pathlib import Path
import sys
import argparse 


def main():
    parser = argparse.ArgumentParser(description="This script start a service that analyze a log when it is passed as an argument, or an entire directory when the argument is one in search of IoCs.")
    parser.add_argument("path")                                 #File or directory
    parser.add_argument("--window", type=int, default=60)       #Time of the sliding window
    parser.add_argument("--threshold", type=int, default=10)    #The number of errors to warning
    parser.add_argument("--vt-key")                             #VirusTotal api key

    args = parser.parse_args()
    focus_path = Path(args.path)

    if focus_path.is_file():
        print(f"es el fichero {focus_path}")
    elif focus_path.is_dir():
        print(f"es el directorio {focus_path}")
    else:
        sys.exit("ruta no encontrada")


if __name__ == "__main__":
    main()
