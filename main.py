#!/usr/bin/env python3
"""JNL CRAFTS interactive terminal launcher. No HTTP server is started."""
from pathlib import Path
import os, sys
ROOT=Path(__file__).resolve().parent
os.environ.setdefault('JNL_EMBEDDED_WORKER','0')
os.environ.setdefault('JNL_TG_BOT','0')
os.environ.setdefault('JNL_POOL_MONITOR','0')
os.environ.setdefault('JNL_TG_BACKUP','0')
os.environ.setdefault('JNL_ROTATION','0')
sys.path.insert(0,str(ROOT/'webapp'))
from cli import main
if __name__=='__main__': main()
