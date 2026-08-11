import { z } from "zod";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DATA_PATH = join(__dirname, "..", "data", "dataset.json");

export const HospitalRecordSchema = z.object({
  id: z.string(),
  patient_name: z.string(),
  age: z.number().int().min(0).max(120),
  gender: z.enum(["Male", "Female"]),
  race: z.string().optional(),
  admission_date: z.string(),
  discharge_date: z.string(),
  length_of_stay: z.number().int().min(0),
  department: z.string(),
  primary_diagnosis: z.string(),
  secondary_diagnoses: z.array(z.string()).optional(),
  procedures: z.array(z.string()).optional(),
  insurance_provider: z.string(),
  total_charges: z.number().min(0),
  readmission_30d: z.boolean(),
  mortality: z.boolean(),
  emergency_admission: z.boolean(),
});

export const DatasetSchema = z.array(HospitalRecordSchema);
export type HospitalRecord = z.infer<typeof HospitalRecordSchema>;

export function loadAndValidate(): { valid: HospitalRecord[]; errors: z.ZodError[] } {
  const raw = JSON.parse(readFileSync(DATA_PATH, "utf-8"));
  const valid: HospitalRecord[] = [];
  const errors: z.ZodError[] = [];
  for (const item of raw) {
    const result = HospitalRecordSchema.safeParse(item);
    if (result.success) {
      valid.push(result.data);
    } else {
      errors.push(result.error);
    }
  }
  return { valid, errors };
}

export function validateRecord(record: unknown): record is HospitalRecord {
  return HospitalRecordSchema.safeParse(record).success;
}
