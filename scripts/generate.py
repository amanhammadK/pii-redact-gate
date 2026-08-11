import json, random, os, math
from pathlib import Path
from datetime import datetime, timedelta

HERE = Path(__file__).parent
DATA_DIR = HERE.parent / "data"

def gen_hospital(n=2000):
    random.seed(42)
    first_names = ["James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda",
                   "David", "Elizabeth", "William", "Barbara", "Richard", "Susan", "Joseph", "Jessica"]
    last_names = ["Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis",
                  "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson", "Thomas"]
    diagnoses = [
        "Type 2 Diabetes", "Hypertension", "Pneumonia", "Heart Failure", "COPD",
        "Acute Myocardial Infarction", "Stroke", "Appendicitis", "Kidney Stones",
        "Urinary Tract Infection", "Cellulitis", "Atrial Fibrillation", "Anemia",
        "Hypothyroidism", "Osteoarthritis", "Asthma", "Gastroenteritis", "Fracture"
    ]
    procedures = [
        "Chest X-Ray", "Blood Panel", "MRI Brain", "CT Abdomen", "ECG",
        "Echocardiogram", "Colonoscopy", "Endoscopy", "Biopsy", "Angiography",
        "Dialysis Session", "Physical Therapy", "IV Therapy", "Wound Care"
    ]
    departments = ["Emergency", "Cardiology", "Neurology", "Orthopedics", "Internal Medicine",
                   "Surgery", "Pediatrics", "Oncology", "Radiology", "ICU"]
    insurance = ["Blue Cross", "Aetna", "UnitedHealth", "Cigna", "Medicare", "Medicaid", "Humana"]
    out = []
    base_time = datetime(2024, 1, 1)
    for i in range(n):
        first = random.choice(first_names)
        last = random.choice(last_names)
        age = int(random.gauss(55, 20))
        age = max(1, min(age, 95))
        admit_time = base_time + timedelta(days=random.randint(0, 365), hours=random.randint(0, 23))
        stay_days = random.choices([1,2,3,5,7,10,14,21], weights=[30,25,15,12,8,5,3,2], k=1)[0]
        discharge_time = admit_time + timedelta(days=stay_days)
        num_diagnoses = random.choices([1,2,3,4], weights=[40,35,18,7], k=1)[0]
        num_procedures = random.choices([1,2,3,4,5], weights=[35,30,20,10,5], k=1)[0]
        total_charges = round(random.lognormvariate(9.5, 0.8), 2)
        out.append({
            "id": f"pt_{i:06d}",
            "patient_name": f"{first} {last}",
            "age": age,
            "gender": random.choice(["Male", "Female"]),
            "race": random.choice(["White", "Black", "Hispanic", "Asian", "Other"]),
            "admission_date": admit_time.strftime("%Y-%m-%d"),
            "discharge_date": discharge_time.strftime("%Y-%m-%d"),
            "length_of_stay": stay_days,
            "department": random.choice(departments),
            "primary_diagnosis": random.choice(diagnoses),
            "secondary_diagnoses": random.sample(diagnoses, min(num_diagnoses, len(diagnoses))),
            "procedures": random.sample(procedures, min(num_procedures, len(procedures))),
            "insurance_provider": random.choice(insurance),
            "total_charges": total_charges,
            "readmission_30d": random.random() < 0.12,
            "mortality": random.random() < 0.03,
            "emergency_admission": random.random() < 0.4,
        })
    return out

def main():
    data = gen_hospital()
    DATA_DIR.mkdir(exist_ok=True)
    out = DATA_DIR / "dataset.json"
    out.write_text(json.dumps(data, indent=2) + "\n")
    print(f"Generated {len(data)} hospital records")
    print(f"Saved to {out}")

if __name__ == "__main__":
    main()
