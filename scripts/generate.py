import json, random, os, math
from pathlib import Path

HERE = Path(__file__).parent
DATA_DIR = HERE.parent / "data"

        random.seed(41); depts=["Cardiology","Neurology","Oncology","Orthopedics","Pediatrics"]; diag=["Hypertension","Migraine","Fracture","Pneumonia","Diabetes"]; out=[]
        for i in range(n):
            out.append({"patient_id":f"P{5000+i}","age":random.randint(1,90),"diagnosis":random.choice(diag),"department":random.choice(depts),"admission":f"2024-02-{(i%27)+1:02d}","discharge":f"2024-02-{(i%27)+1:02d}","readmitted":random.random()>0.8})
        return out

import json, random, os, math
from pathlib import Path

HERE = Path(__file__).parent
DATA_DIR = HERE.parent / "data"

GENERATORS = {"hospital-records-dataset": gen_hospital}

def main():
    name = "hospital-records-dataset"
    func = GENERATORS[name]
    data = func()
    DATA_DIR.mkdir(exist_ok=True)
    out = DATA_DIR / "dataset.json"
    out.write_text(json.dumps(data, indent=2) + "\n")
    print(f"Wrote {len(data)} records to {out}")

if __name__ == "__main__":
    main()
