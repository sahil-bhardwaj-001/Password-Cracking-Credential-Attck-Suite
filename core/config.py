# -*- coding: utf-8 -*-
# Copyright (c) 2026 Sahil Bhardwaj. All Rights Reserved.
# Password Cracking & Credential Attack Suite
# Licensed under the MIT License. See LICENSE file for details.

import platform
import os
import sys

class Config:
    APP_NAME = "Password Cracking & Credential Attack Suite"
    VERSION = "0.2.0 (Beta)"
    
    # OS Detection
    OS_TYPE = platform.system().lower() # 'linux', 'windows', 'darwin'
    
    # Paths
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    REPORTS_DIR = os.path.join(BASE_DIR, 'reports')
    
    @staticmethod
    def is_windows():
        return Config.OS_TYPE == 'windows'
    
    @staticmethod
    def is_linux():
        return Config.OS_TYPE == 'linux'

    @staticmethod
    def get_platform_info():
        return f"{platform.system()} {platform.release()} ({platform.machine()})"

# Create directories if they don't exist
os.makedirs(Config.REPORTS_DIR, exist_ok=True)
