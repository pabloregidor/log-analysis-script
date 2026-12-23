from pathlib import Path
from parser import parse
import sys
import argparse 
import time
import os


def main():
    parser = argparse.ArgumentParser(description="This script start a service that analyze a log when it is passed as an argument, or an entire directory when the argument is one in search of IoCs.")
    parser.add_argument("path")                                 #File or directory
    parser.add_argument("--window", type=int, default=60)       #Time of the sliding window
    parser.add_argument("--threshold", type=int, default=10)    #The number of errors to warning
    parser.add_argument("--vt-key")                             #VirusTotal api key

    args = parser.parse_args()
    focus_path = Path(args.path)

    if focus_path.is_file():
        
        with open(focus_path, encoding="utf-8", errors="replace") as f:
            f.seek(0,os.SEEK_END)
            
            try:
                while(True):
                    newLine = f.readline()
                    
                    if newLine:
                        l = parse(newLine)
                        print(l)
                    else: 
                        time.sleep(2)

            except KeyboardInterrupt:
                print("Bye")

    elif focus_path.is_dir():
        print(f"es el directorio {focus_path}")
    else:
        sys.exit("ruta no encontrada")


if __name__ == "__main__":
    main()
