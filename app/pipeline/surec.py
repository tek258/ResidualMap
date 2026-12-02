"""Alt süreç ayarları. Windows'ta docker, bash gibi konsol programları her çağrıda yeni bir konsol
penceresi (Windows 11'de Terminal sekmesi) açabiliyor; ortam durumu birkaç saniyede bir sorulduğu
için ekran sekmeyle doluyordu. PENCERESIZ bunu engeller; çıktı yine uygulamaya gelir."""

import subprocess
import sys

PENCERESIZ = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if sys.platform == "win32" else {}
