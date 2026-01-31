# -*- coding: utf-8 -*-
# Copyright (c) 2026 Sahil Bhardwaj. All Rights Reserved.
# Password Cracking & Credential Attack Suite
# Licensed under the MIT License. See LICENSE file for details.

import sys
import os
import time

# Ensure we can import from core/dictionary/etc
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.config import Config
from core.logger import logger
from dictionary.generator import DictionaryGenerator
from hash_extraction.linux import LinuxExtractor
from hash_extraction.windows import WindowsExtractor
from brute_force.engine import BruteForceSimulator
from analyzer.strength import PasswordAnalyzer
from cracker.engine import PasswordCracker
from reports.generator import ReportGenerator

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def print_header():
    clear_screen()
    print("=" * 60)
    print(f"{Config.APP_NAME} v{Config.VERSION}".center(60))
    print("Interactive Mode".center(60))
    print("=" * 60)
    print()

def get_input(prompt, default=None):
    if default:
        user_input = input(f"{prompt} [{default}]: ")
        return user_input if user_input else default
    return input(f"{prompt}: ")

def pause():
    print()
    input("Press Enter to continue...")

def dictionary_menu():
    print_header()
    print("--- Dictionary Generator ---")
    print("Select Mode:")
    print("1. Seed-based (Patterns)")
    print("2. Crunch Mode (Permutations)")
    
    mode = get_input("Select Mode", "1")
    gen = DictionaryGenerator()
    
    if mode == '2':
        # Crunch Mode
        print("\n--- Crunch Mode ---")
        min_len_str = get_input("Min Length", "1")
        max_len_str = get_input("Max Length", "3")
        charset = get_input("Characters (leave empty for lowercase alpha)", "abcdefghijklmnopqrstuvwxyz")
        output_file = get_input("Output filename", "crunch_wordlist.txt")
        
        try:
            min_len = int(min_len_str)
            max_len = int(max_len_str)
            print(f"\nGenerating permutations of '{charset}' (Length {min_len}-{max_len})...")
            count, path = gen.stream_crunch_to_file(min_len, max_len, charset, output_file)
            print(f"\n[+] Success! Generated {count} words.")
            print(f"[+] Saved to: {path}")
        except ValueError:
            print("[-] Invalid number format.")
        except Exception as e:
            print(f"[-] Error: {e}")
            
    else:
        # Defaults to Seed-based
        seeds_input = get_input("Enter base words (space separated)")
        if not seeds_input:
            return
        seeds = seeds_input.split()
        
        output_file = get_input("Output filename", "wordlist.txt")
        
        use_nums = get_input("Append numbers/years? (y/n)", "y").lower() == 'y'
        use_symbols = get_input("Append symbols? (y/n)", "n").lower() == 'y'
        use_leet = get_input("Apply Leetspeak mutation? (y/n)", "n").lower() == 'y'
        
        print("\nGenerating...")
        try:
            gen = DictionaryGenerator(seeds)
            gen.generate_patterns(include_numbers=use_nums, include_symbols=use_symbols)
            gen.apply_mutations(leetspeak=use_leet)
            count, path = gen.save_to_file(output_file)
            print(f"\n[+] Success! Generated {count} words.")
            print(f"[+] Saved to: {path}")
        except Exception as e:
            print(f"\n[-] Error: {e}")
    
    pause()

def extraction_menu():
    print_header()
    print("--- Hash Extraction ---")
    
    print("Select Target OS:")
    print("1. Linux")
    print("2. Windows")
    print("0. Back")
    
    choice = get_input("Select Option")
    
    extractor = None
    os_name = ""
    
    if choice == '1':
        extractor = LinuxExtractor()
        os_name = "linux"
    elif choice == '2':
        extractor = WindowsExtractor()
        os_name = "windows"
    elif choice == '0':
        return
    else:
        print("Invalid choice.")
        pause()
        return

    input_file = get_input("Enter path to input file (e.g., shadow or pwdump) or Press Enter for Live Extraction")
    
    # If input_file is empty, it means we want live extraction.
    # We pass None to the extractor methods which handle defaults.
    if not input_file:
         input_file = None
         print(f"\n[*] Starting LIVE extraction for {os_name}...")
    elif not os.path.exists(input_file):
        print("[-] File not found.")
        pause()
        return

    try:
        results = extractor.extract(input_file)
        if results:
            print(f"\n[+] Extracted {len(results)} CRACKABLE hashes:")
            
            # Check for salted hashes to print advice later
            has_salted = False
            
            for res in results:
                print(f"    User: {res['username']}, Algo: {res['algorithm']}")
                if res.get('is_salted'):
                     has_salted = True
                     print(f"    [!] Salted: Yes | Salt: {res.get('salt')}")
                     print(f"    [i] Advice: {res.get('recommendations')}")
                     print("")

            if has_salted:
                 print("[*] Note: Salted hashes are harder to crack. Use the 'Password Cracker' module")
                 print("    with 'Linux Shadow' algorithm or external tools like Hashcat/John.")
            
            save_report = get_input("\nSave report to JSON? (y/n)", "n").lower() == 'y'
            if save_report:
                report_path = get_input("Output report path", f"extracted_hashes_{os_name}.json")
                reporter = ReportGenerator()
                reporter.findings = results
                reporter.set_summary({'module': 'Hash Extraction', 'count': len(results), 'source': input_file if input_file else 'Live System'})
                reporter.generate_json_report(report_path)
                print(f"[+] Report saved to {report_path}")
        else:
            print("[-] No hashes found or extraction requires higher privileges.")
    except Exception as e:
        print(f"\n[-] Error: {e}")
        
    pause()

def brute_force_menu():
    print_header()
    print("--- Brute Force Simulation ---")
    
    algos = ['MD5', 'NTLM', 'SHA-256', 'Blowfish (bcrypt)']
    print("Available Algorithms:")
    for i, algo in enumerate(algos, 1):
        print(f"{i}. {algo}")
    
    choice = get_input("Select Algorithm (1-4)")
    try:
        idx = int(choice) - 1
        if idx < 0 or idx >= len(algos):
            raise ValueError
        selected_algo = algos[idx]
    except ValueError:
        print("Invalid selection.")
        pause()
        return

    max_len_str = get_input("Max Password Length to Simulate", "12")
    try:
        max_len = int(max_len_str)
    except:
        max_len = 12
        
    print(f"\nSimulating for {selected_algo} up to length {max_len}...")
    try:
        sim = BruteForceSimulator()
        results = sim.simulate(selected_algo, max_length=max_len)
        
        print(f"\n{'Length':<10} | {'Keyspace':<20} | {'Time':<20} | {'Feasibility':<15}")
        print("-" * 75)
        for r in results:
            print(f"{r['length']:<10} | {r['keyspace']:<20.0f} | {r['formatted_time']:<20} | {r['feasibility']:<15}")
    except Exception as e:
        print(f"\n[-] Error: {e}")

    pause()

def analyzer_menu():
    print_header()
    print("--- Password Strength Analyzer ---")
    
    pwd = get_input("Enter password to analyze")
    if not pwd:
        return

    try:
        analyzer = PasswordAnalyzer()
        res = analyzer.analyze(pwd)
        
        print("\nanalysis Results:")
        print(f"Score: {res['score_out_of_5']}/5")
        print(f"Risk Level: {res['risk_level']}")
        print(f"Entropy: {res['entropy']:.2f} bits")
        
        if res['recommendations']:
            print("\nRecommendations:")
            for rec in res['recommendations']:
                print(f" - {rec}")
    except Exception as e:
        print(f"\n[-] Error: {e}")
        
    pause()

def cracker_menu():
    print_header()
    print("--- Password Cracker (Dictionary Attack) ---")
    
    target_hash = get_input("Enter Target Hash (or 'file' to read from file)")
    
    if target_hash.lower() == 'file':
        hash_file = get_input("Path to hash file")
        if not os.path.exists(hash_file):
            print("[-] File not found.")
            pause()
            return
    else:
        hash_file = None
        
    print("\nSelect Algorithm:")
    cracker = PasswordCracker()
    algos = list(cracker.algorithms.keys())
    for i, algo in enumerate(algos, 1):
        print(f"{i}. {algo}")
        
    choice = get_input("Select Algorithm")
    try:
        idx = int(choice) - 1
        if idx < 0 or idx >= len(algos): raise ValueError
        algo_name = algos[idx]
    except:
        print("[-] Invalid selection.")
        pause()
        return

    print("\nSelect Attack Mode:")
    print("1. Dictionary Attack (Wordlist)")
    print("2. Brute Force Attack (Runtime)")
    mode_choice = get_input("Select Mode", "1")
    
    found = None
    start_time = time.time()
    
    try:
        if mode_choice == '2':
            # Brute Force
            print("Select Character Set:")
            print("1. Lowercase (a-z)")
            print("2. Uppercase (A-Z)")
            print("3. Numbers (0-9)")
            print("4. Letters (a-z, A-Z)")
            print("5. Alphanumeric (a-z, A-Z, 0-9)")
            print("6. Alphanumeric + Special")
            
            charset_opt = get_input("Select Charset", "1")
            
            lower = "abcdefghijklmnopqrstuvwxyz"
            upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            nums = "0123456789"
            special = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
            
            chars = lower
            if charset_opt == '2': chars = upper
            elif charset_opt == '3': chars = nums
            elif charset_opt == '4': chars = lower + upper
            elif charset_opt == '5': chars = lower + upper + nums
            elif charset_opt == '6': chars = lower + upper + nums + special
            
            min_len_in = get_input("Min Length", "1")
            max_len_in = get_input("Max Length", "4")
            
            try:
                min_len = int(min_len_in)
                max_len = int(max_len_in)
                
                if min_len < 1: min_len = 1
                if max_len < min_len: max_len = min_len
                    
                if max_len > 6:
                     print("[!] Warning: Length > 6 may take a very long time in Python.")
            except:
                min_len = 1
                max_len = 4
                
            print(f"\nStarting Brute Force using {algo_name}...")
            if hash_file:
                 print("[-] Brute force on file not implemented in this demo (too slow). Single target only.")
                 found = None
            else:
                 found = cracker.crack_brute_force(target_hash, algo_name, chars, min_len, max_len)
            
        else:
            # Dictionary Attack
            wordlist = get_input("Path to Wordlist")
            if not os.path.exists(wordlist):
                print("[-] Wordlist not found.")
                pause()
                return
            
            print(f"\nStarting Dictionary Attack using {algo_name}...")
            
            if hash_file:
                 with open(hash_file, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if not line: continue
                        if ":" in line:
                            parts = line.split(":", 1)
                            user, thash = parts[0], parts[1]
                        else:
                            user, thash = "?", line
                            
                        res = cracker.crack_single(thash, wordlist, algo_name)
                        if res: print(f"[+] CRACKED: {user}:{thash} => {res}")
                        else: print(f"[-] Failed: {user}:{thash}")
                 found = None # handled in loop
            else:    
                found = cracker.crack_single(target_hash, wordlist, algo_name)

        if not hash_file:
            if found:
                print(f"\n[+] PASSWORD FOUND: {found}")
            else:
                print("\n[-] Password not found.")
             
    except Exception as e:
        print(f"[-] Error: {e}")
        
    print(f"\nTime Elapsed: {time.time() - start_time:.2f}s")
    pause()

def check_environment():
    """
    Verifies that the environment is suitable for running the tool.
    """
    print("Checking environment...", end='\r')
    
    # 1. Python Version
    if sys.version_info < (3, 6):
        print("[-] Error: Python 3.6+ is required.")
        sys.exit(1)
        
    # 2. Check for optional libraries (crypt on Windows)
    if os.name == 'nt':
        try:
            import crypt
        except ImportError:
            # Expected on Windows, just a warning that Linux hashing won't work perfectly
            pass
            
    # 3. Privileges Check (Informational)
    is_admin = False
    try:
        if os.name == 'nt':
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            is_admin = os.geteuid() == 0
    except:
        pass
        
    if is_admin:
        print("[+] Environment OK. Running with ADMIN/ROOT privileges.")
    else:
        print("[*] Environment OK. Running as standard user (some features regarding Live Extraction may be limited).")
    
    time.sleep(1)

def main_menu():
    check_environment()
    while True:
        print_header()
        print("1. Dictionary Generator")
        print("2. Hash Extraction")
        print("3. Brute Force Time Simulator")
        print("4. Password Strength Analyzer")
        print("5. Password Cracker (Attack)")
        print("0. Exit")
        print()
        
        choice = get_input("Select Option")
        
        if choice == '1':
            dictionary_menu()
        elif choice == '2':
            extraction_menu()
        elif choice == '3':
            brute_force_menu()
        elif choice == '4':
            analyzer_menu()
        elif choice == '5':
            cracker_menu()
        elif choice == '0':
            print("\nExiting...")
            break
        else:
            print("Invalid option. Please try again.")
            time.sleep(1)

if __name__ == '__main__':
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\n\nExiting...")
