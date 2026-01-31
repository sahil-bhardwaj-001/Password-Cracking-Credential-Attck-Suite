import json
import os
import datetime
from core.config import Config

class ReportGenerator:
    def __init__(self):
        self.findings = []
        self.summary = {}
        self.generated_at = datetime.datetime.now().isoformat()

    def add_finding(self, finding):
        self.findings.append(finding)

    def set_summary(self, summary_data):
        self.summary = summary_data

    def generate_text_report(self, filepath):
        with open(filepath, 'w') as f:
            f.write("==================================================\n")
            f.write(f"PCCAS Audit Report\n")
            f.write(f"Generated: {self.generated_at}\n")
            f.write("==================================================\n\n")
            
            f.write("1. EXECUTIVE SUMMARY\n")
            f.write("-" * 20 + "\n")
            for key, value in self.summary.items():
                f.write(f"{key}: {value}\n")
            f.write("\n")
            
            f.write("2. FINDINGS\n")
            f.write("-" * 20 + "\n")
            for idx, item in enumerate(self.findings, 1):
                f.write(f"Item #{idx}\n")
                if isinstance(item, dict):
                    for k, v in item.items():
                        f.write(f"  {k}: {v}\n")
                else:
                    f.write(f"  {item}\n")
                f.write("\n")
                
            f.write("3. RECOMMENDATIONS\n")
            f.write("-" * 20 + "\n")
            f.write(" - Enforce minimum password length of 12 characters.\n")
            f.write(" - Require complexity (Upper, Lower, Symbol, Number).\n")
            f.write(" - Regularly audit stored credentials.\n")
            
        return filepath

    def generate_json_report(self, filepath):
        data = {
            'meta': {
                'generated_at': self.generated_at,
                'tool': Config.APP_NAME,
                'version': Config.VERSION
            },
            'summary': self.summary,
            'findings': self.findings
        }
        
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=4)
            
        return filepath
