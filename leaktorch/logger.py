"""
leaktorch/logger.py
Centralized logging for LeakTorch
"""

import logging
import sys
from typing import Optional

# Library code only logs. Handlers are configured by the application (the CLI
# calls setup_logger), so importing leaktorch never changes logging output.
logger = logging.getLogger("leaktorch")
logger.addHandler(logging.NullHandler())


def setup_logger(
    name: str = "leaktorch",
    level: int = logging.INFO,
    log_file: Optional[str] = None
) -> logging.Logger:
    """
    Configure and return logger instance
    
    Safe to call repeatedly: handlers added by an earlier call are replaced,
    so the level can be changed.
    """
    configured = logging.getLogger(name)
    configured.setLevel(level)
    
    for handler in list(configured.handlers):
        if getattr(handler, '_leaktorch_handler', False):
            configured.removeHandler(handler)
            handler.close()
    
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%H:%M:%S"
    )
    
    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setLevel(level)
    console_handler.setFormatter(formatter)
    console_handler._leaktorch_handler = True
    configured.addHandler(console_handler)
    
    if log_file:
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(formatter)
        file_handler._leaktorch_handler = True
        configured.addHandler(file_handler)
    
    return configured
