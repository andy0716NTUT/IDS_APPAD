"""Real loopback, two public-context clients, fixed JSON model. Not a latency study."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import random
from threading import Thread

from werkzeug.serving import make_server
from experiments.common import ROOT, append_jsonl, environment, new_run, sha256, stage, write_json
from experiments.model import plain_score, sigmoid, transform
from experiments.workload import WorkloadConfig, generate


def run(model_path):
    from ckks_homomorphic_encryption import CKKSEncryptor
    from server_module.remote_server import RemoteLRModelServer
    from server_module.server import LRModelServer
    from server_module.server_app import create_app
    model=json.loads(Path(model_path).read_text(encoding="utf-8"))
    path=new_run(ROOT/"results/raw","http-loopback-smoke")
    info={"status":"running","kind":"loopback_smoke_not_formal_latency","model_sha256":sha256(model_path),
          "environment":environment(),"protocol":"http-context-v2","count":8,"clients":2,
          "source_sha256":{f:sha256(ROOT/f) for f in ["server_module/server.py","server_module/server_app.py","server_module/remote_server.py"]},
          "network":"127.0.0.1 only; same-process WSGI thread; sequential interleaved clients",
          "activation":"server encrypted logit; client precise sigmoid; not local encrypted cubic", "initialization_ns":{}}
    write_json(path/"manifest.json",info)
    server=LRModelServer.from_weights(dict(zip(model["features"],model["weights"])),model["bias"])
    app=create_app(isolated=True,model_server=server)
    http=make_server("127.0.0.1",0,app)
    thread=Thread(target=http.serve_forever,daemon=True);thread.start()
    try:
        clients=[];encryptors=[]
        for index in range(2):
            with stage(info["initialization_ns"],f"client_{index}_ckks"):
                enc=CKKSEncryptor(n_threads=1)
            remote=RemoteLRModelServer(f"http://127.0.0.1:{http.server_port}",enc.context,timeout=30)
            with stage(info["initialization_ns"],f"client_{index}_context_export_upload"):
                remote._ensure_context_uploaded()
            clients.append(remote);encryptors.append(enc)
        records=generate(WorkloadConfig(**model["training_config"]["workload"]))
        members=set(model["test_sample_keys"])
        records=[r for r in records if r["sample_key"] in members]
        random.Random(43).shuffle(records)
        info["public_context_count"]=len(app.extensions["appad_state"].contexts)
        info["server_has_any_secret_context"]=any(c.has_secret_key() for c in app.extensions["appad_state"].contexts.values())
        info["server_initialized_local_private_context"]=server._ckks_model is not None
        write_json(path/"manifest.json",info)
        with (path/"attempts.jsonl").open("x",encoding="utf-8") as output:
            for index,record in enumerate(records[:8]):
                client=index%2
                row={"sample_key":record["sample_key"],"client":client,"status":"success","timings":{},"fallback":False,
                     "encrypted_fields":model["features"],"label":record["label"]}
                try:
                    with stage(row["timings"],"client_e2e"):
                        with stage(row["timings"],"preprocessing"):
                            vector=transform(record,model)
                        with stage(row["timings"],"encryption"):
                            payload={"plain":{},"encrypted":{f:encryptors[client].encrypt(v) for f,v in zip(model["features"],vector)}}
                        with stage(row["timings"],"remote_client_pipeline"):
                            encrypted_logit=clients[client].infer(payload)
                        with stage(row["timings"],"decryption"):
                            logit=float(encryptors[client].decrypt(encrypted_logit))
                        with stage(row["timings"],"result_processing"):
                            row.update(score=sigmoid(logit),prediction=int(logit>=0))
                    row.update(plain_score=plain_score(vector,model),http_metrics=clients[client].last_request_metrics)
                    row["absolute_error"]=abs(row["score"]-row["plain_score"])
                except Exception as exc:
                    row.update(status="failure",reason_code=type(exc).__name__)
                append_jsonl(output,row)
        info["status"]="complete"
    except Exception as exc:
        info.update(status="failed",reason_code=type(exc).__name__)
        write_json(path/"manifest.json",info)
        raise
    finally:
        http.shutdown();http.server_close();thread.join(timeout=5)
    info["attempts_sha256"]=sha256(path/"attempts.jsonl")
    write_json(path/"manifest.json",info)
    return path


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--model",required=True)
    a=p.parse_args();print(run(a.model))
