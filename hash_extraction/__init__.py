from core.config import Config
from .linux import LinuxExtractor
from .windows import WindowsExtractor

def get_extractor():
    """
    Factory method to return the appropriate extractor for the current OS 
    or based on explicit user selection (TODO: add explicit selection).
    
    For now, defaults to the running OS's style or generic.
    Since this is an offline tool, a Linux user might want to analyze Windows hashes.
    So we should probably separate this by 'mode' rather than just OS.
    
    BUT, for 'get_extractor', we will return a dictionary of available extractors
    or a specific one if requested.
    """
    pass

class HashExtractionEngine:
    def __init__(self):
        self.extractors = {
            'linux': LinuxExtractor(),
            'windows': WindowsExtractor()
        }
    
    def extract(self, target_os, source_path):
        target_os = target_os.lower()
        if target_os in self.extractors:
            return self.extractors[target_os].extract(source_path)
        else:
            raise ValueError(f"Unsupported target OS: {target_os}")
