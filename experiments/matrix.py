"""Bounded, predeclared follow-up: field count, sample count, sensitivity ratio."""
from __future__ import annotations
import argparse
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys

from experiments.common import ROOT, new_run, sha256, write_json


def run(model_path):
    run_dir=new_run(ROOT/"results/raw","matrix-v1")
    info={"status":"running","protocol":"matrix-v1","model_sha256":sha256(model_path),"children":[],
          "scope":"exploratory bounded scalability; field1/2 partial privacy never pooled with full4; 1 run per condition; no CI",
          "command":["python","-m","experiments.matrix","--model",str(model_path)]}
    write_json(run_dir/"manifest.json",info)
    # Baseline 16/96 pilots already support this bounded expansion. Freeze every
    # config before launching any child; do not select based on observed scores.
    tasks=[]
    for count in [8,32]:
        for fields in [1,2,4]:
            cfg={"kind":f"matrix-fields{fields}-n{count}","sample_count":count,"repeats":1,"warmup_pairs":2,
                 "seed":43,"delta":.05,"modes":["plaintext","ckks"],"serialization_diagnostic":True,
                 "protocol":"A1-v2-matrix-v1","encrypted_field_count":fields}
            tasks.append(("experiments.benchmark",cfg))
    for ratio in [0.0,.5,1.0]:
        cfg={"count":40,"users":200,"seed":47,"anomaly_ratio":.2,"sensitive_ratio":ratio,
             "scenarios":["steady"],"rates":[20.0],"warmup_pairs":2,
             "note":"fixed features and arrivals; independent sensitivity stream; target20/s; exploratory one process per ratio"}
        tasks.append(("experiments.traffic",cfg))
    for index,(module,cfg) in enumerate(tasks):
        config_path=run_dir/f"config-{index}.json"
        write_json(config_path,cfg)
    for index,(module,cfg) in enumerate(tasks):
        config_path=run_dir/f"config-{index}.json"
        result=subprocess.run([sys.executable,"-m",module,"--model",str(model_path),"--config",str(config_path)],
                              cwd=ROOT,capture_output=True,text=True,check=True)
        child=Path(result.stdout.strip().splitlines()[-1])
        info["children"].append({"module":module,"run_key":child.name,"config":cfg,"config_sha256":sha256(config_path),
                                 "manifest_sha256":sha256(child/"manifest.json")})
        write_json(run_dir/"manifest.json",info)
        print(child.name,flush=True)
    info["status"]="complete";write_json(run_dir/"manifest.json",info)
    return run_dir


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--model",required=True)
    a=p.parse_args();print(run(a.model))
