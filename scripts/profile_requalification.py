"""Measure fingerprint overhead separately from model replay on fixed inputs."""
import argparse
import cProfile
import io
import json
from pathlib import Path
import pstats
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from backend.validation.requalification import ModelRequalificationSession

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    report=json.loads(args.report.read_text())
    profiler=cProfile.Profile()
    results=[]
    for base in report['bases'].values():
        session=ModelRequalificationSession(base['certificate'],**base['original_inputs'])
        profiler.enable()
        for _ in range(20):
            result=session.requalify(**base['original_inputs'])
            results.append(result['status'])
        profiler.disable()
    stream=io.StringIO()
    pstats.Stats(profiler,stream=stream).sort_stats('cumulative').print_stats(35)
    with args.output.open('x') as out:
        json.dump({'runs':len(results),'all_verified':all(s=='verified' for s in results),
                   'scope':'Profiler overhead included; attribution diagnostic, not paired benchmark',
                   'profile':stream.getvalue()},out,indent=2)
    print(stream.getvalue())
if __name__=='__main__':main()
