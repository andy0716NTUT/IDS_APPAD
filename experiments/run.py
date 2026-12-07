"""Unified research entry: python -m experiments.run COMMAND [arguments]."""
import runpy
import sys

COMMANDS={"threshold-readout":"threshold_readout","threshold-sweep":"threshold_sweep","model":"model","benchmark":"benchmark","traffic":"traffic","analyze":"analyze",
          "supplement":"supplement","matrix":"matrix","analyze-matrix":"analyze_matrix","http-smoke":"http_smoke","init-probe":"initialization_probe","report":"report","verify":"verify"}

if __name__=="__main__":
    if len(sys.argv)<2 or sys.argv[1] not in COMMANDS:
        print(__doc__+"\nCommands: "+", ".join(COMMANDS))
        raise SystemExit(0 if len(sys.argv)<2 or sys.argv[1] in {"-h","--help"} else 2)
    command=sys.argv.pop(1)
    runpy.run_module("experiments."+COMMANDS[command],run_name="__main__")
