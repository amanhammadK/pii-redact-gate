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
    diagnoses = {
        "Type 2 Diabetes": {"avg_stay": 5, "dept": "Internal Medicine", "readmit_rate": 0.15, "mortality": 0.02},
        "Hypertension": {"avg_stay": 3, "dept": "Cardiology", "readmit_rate": 0.10, "mortality": 0.01},
        "Pneumonia": {"avg_stay": 7, "dept": "Internal Medicine", "readmit_rate": 0.12, "mortality": 0.05},
        "Heart Failure": {"avg_stay": 8, "dept": "Cardiology", "readmit_rate": 0.20, "mortality": 0.08},
        "COPD": {"avg_stay": 6, "dept": "Internal Medicine", "readmit_rate": 0.18, "mortality": 0.04},
        "Acute Myocardial Infarction": {"avg_stay": 7, "dept": "Cardiology", "readmit_rate": 0.15, "mortality": 0.10},
        "Stroke": {"avg_stay": 10, "dept": "Neurology", "readmit_rate": 0.12, "mortality": 0.12},
        "Appendicitis": {"avg_stay": 3, "dept": "Surgery", "readmit_rate": 0.05, "mortality": 0.01},
        "Kidney Stones": {"avg_stay": 2, "dept": "Surgery", "readmit_rate": 0.08, "mortality": 0.005},
        "Urinary Tract Infection": {"avg_stay": 2, "dept": "Internal Medicine", "readmit_rate": 0.10, "mortality": 0.005},
        "Cellulitis": {"avg_stay": 4, "dept": "Internal Medicine", "readmit_rate": 0.08, "mortality": 0.01},
        "Atrial Fibrillation": {"avg_stay": 4, "dept": "Cardiology", "readmit_rate": 0.12, "mortality": 0.03},
        "Anemia": {"avg_stay": 3, "dept": "Internal Medicine", "readmit_rate": 0.10, "mortality": 0.01},
        "Hypothyroidism": {"avg_stay": 2, "dept": "Internal Medicine", "readmit_rate": 0.05, "mortality": 0.005},
        "Osteoarthritis": {"avg_stay": 3, "dept": "Orthopedics", "readmit_rate": 0.07, "mortality": 0.005},
        "Asthma": {"avg_stay": 3, "dept": "Internal Medicine", "readmit_rate": 0.15, "mortality": 0.01},
        "Gastroenteritis": {"avg_stay": 2, "dept": "Internal Medicine", "readmit_rate": 0.08, "mortality": 0.01},
        "Fracture": {"avg_stay": 4, "dept": "Orthopedics", "readmit_rate": 0.06, "mortality": 0.01},
    }
    procedures = {
        "Chest X-Ray": 500, "Blood Panel": 200, "MRI Brain": 3000, "CT Abdomen": 2500,
        "ECG": 300, "Echocardiogram": 1500, "Colonoscopy": 2000, "Endoscopy": 1800,
        "Biopsy": 1200, "Angiography": 3500, "Dialysis Session": 500, "Physical Therapy": 300,
        "IV Therapy": 200, "Wound Care": 250
    }
    departments = ["Emergency", "Cardiology", "Neurology", "Orthopedics", "Internal Medicine",
                   "Surgery", "Pediatrics", "Oncology", "Radiology", "ICU"]
    insurance = ["Blue Cross", "Aetna", "UnitedHealth", "Cigna", "Medicare", "Medicaid", "Humana"]
    insurance_weights = [0.20, 0.15, 0.25, 0.12, 0.15, 0.08, 0.05]
    seasonal_diagnoses = {
        1: ["Pneumonia", "COPD", "Asthma", "Fracture"],
        2: ["Pneumonia", "COPD", "Heart Failure", "Fracture"],
        3: ["Asthma", "Allergies", "Pneumonia"],
        4: ["Asthma", "Allergies"],
        5: ["Asthma"],
        6: ["Heat Stroke", "Dehydration"],
        7: ["Heat Stroke", "Dehydration", "Gastroenteritis"],
        8: ["Heat Stroke", "Gastroenteritis"],
        9: ["Asthma", "Flu"],
        10: ["Flu", "Pneumonia"],
        11: ["Flu", "Pneumonia", "Heart Failure"],
        12: ["Flu", "Pneumonia", "Heart Failure", "Fracture"],
    }
    out = []
    base_time = datetime(2024, 1, 1)
    for i in range(n):
        first = random.choice(first_names)
        last = random.choice(last_names)
        age = int(random.gauss(55, 20))
        age = max(1, min(age, 95))
        if age < 18:
            age = max(1, int(random.gauss(8, 5)))
        month = random.choices(range(1, 13),
            weights=[10, 9, 8, 7, 7, 6, 6, 6, 7, 8, 9, 11], k=1)[0]
        day = random.randint(1, 28)
        hour_weights = [1,1,1,1,2,3,5,7,6,5,4,4,5,6,5,4,4,5,6,5,4,3,2,1]
        admit_hour = random.choices(range(24), weights=hour_weights, k=1)[0]
        admit_time = datetime(2024, month, day, admit_hour, random.randint(0, 59))
        seasonal_pool = seasonal_diagnoses.get(month, list(diagnoses.keys()))
        if random.random() < 0.6:
            primary_diag = random.choice(seasonal_pool)
        else:
            primary_diag = random.choice(list(diagnoses.keys()))
        diag_info = diagnoses[primary_diag]
        age_effect = 1.0
        if age > 70:
            age_effect = 1.5
        elif age > 50:
            age_effect = 1.2
        elif age < 5:
            age_effect = 1.3
        stay_base = diag_info["avg_stay"] * age_effect
        stay_days = max(1, int(random.gauss(stay_base, stay_base * 0.3)))
        if random.random() < 0.05:
            stay_days = random.randint(15, 60)
        discharge_time = admit_time + timedelta(days=stay_days)
        num_diagnoses = random.choices([1,2,3,4], weights=[40,35,18,7], k=1)[0]
        num_procedures = random.choices([1,2,3,4,5], weights=[35,30,20,10,5], k=1)[0]
        proc_costs = []
        for _ in range(num_procedures):
            proc = random.choice(list(procedures.keys()))
            proc_costs.append(procedures[proc])
        base_cost = sum(proc_costs) + stay_days * random.uniform(1500, 3000)
        if age > 65:
            base_cost *= 1.3
        if stay_days > 10:
            base_cost *= 1.5
        total_charges = round(base_cost * random.uniform(0.8, 1.2), 2)
        readmit_rate = diag_info["readmit_rate"] * (1.5 if age > 70 else 1.0)
        mortality_rate = diag_info["mortality"] * (2.0 if age > 70 else 1.0)
        out.append({
            "id": f"pt_{i:06d}",
            "patient_name": f"{first} {last}",
            "age": age,
            "gender": random.choice(["Male", "Female"]),
            "race": random.choices(["White", "Black", "Hispanic", "Asian", "Other"],
                                   weights=[55, 13, 18, 6, 8], k=1)[0],
            "admission_date": admit_time.strftime("%Y-%m-%d"),
            "discharge_date": discharge_time.strftime("%Y-%m-%d"),
            "length_of_stay": stay_days,
            "department": diag_info["dept"],
            "primary_diagnosis": primary_diag,
            "secondary_diagnoses": random.sample(list(diagnoses.keys()), min(num_diagnoses, len(diagnoses))),
            "procedures": random.sample(list(procedures.keys()), min(num_procedures, len(procedures))),
            "insurance_provider": random.choices(insurance, weights=insurance_weights, k=1)[0],
            "total_charges": total_charges,
            "readmission_30d": random.random() < readmit_rate,
            "mortality": random.random() < mortality_rate,
            "emergency_admission": random.random() < (0.6 if primary_diag in ["Acute Myocardial Infarction", "Stroke", "Fracture"] else 0.3),
            "season": ["Winter", "Spring", "Summer", "Fall"][(month - 1) // 3],
            "month": month,
            "age_group": "Pediatric" if age < 18 else "Adult" if age < 65 else "Geriatric",
            "cost_per_day": round(total_charges / max(stay_days, 1), 2),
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
