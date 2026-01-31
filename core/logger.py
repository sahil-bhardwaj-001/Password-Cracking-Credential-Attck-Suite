import logging
import sys
import os
from .config import Config

def setup_logger(name="pccas"):
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    
    # Check if we have handlers already to avoid duplicates
    if not logger.handlers:
        # Console Handler
        c_handler = logging.StreamHandler(sys.stdout)
        c_handler.setLevel(logging.INFO)
        c_format = logging.Formatter('%(name)s - %(levelname)s - %(message)s')
        c_handler.setFormatter(c_format)
        logger.addHandler(c_handler)
        
        # File Handler (Optional, logs to current dir or reports dir)
        # log_file = os.path.join(Config.REPORTS_DIR, 'pccas.log')
        # f_handler = logging.FileHandler(log_file)
        # f_handler.setLevel(logging.DEBUG)
        # f_format = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        # f_handler.setFormatter(f_format)
        # logger.addHandler(f_handler)
        
    return logger

logger = setup_logger()
