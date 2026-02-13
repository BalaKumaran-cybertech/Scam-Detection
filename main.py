# main.py
# FastAPI backend with updated weighted scoring
# Run with:   uvicorn main:app --reload

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Dict, List
import re
import uvicorn

app = FastAPI(title="Rule-Based Scam / Phishing Detector API")
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class TextInput(BaseModel):
    text: str

class DetectionResult(BaseModel):
    final_score: float
    classification: str
    engine_scores: Dict[str, float]          # contribution of each engine (weighted)
    raw_engine_scores: Dict[str, float]      # raw score before weighting
    escalation_bonus: int
    escalation_details: List[str]
    category_breakdown: Dict[str, Dict]
    total_raw_score_before_weighting: float

class RuleBasedScamDetector:
    def __init__(self):
        self.categories = {
            'A_Money_Request': {        # → Payment Engine
                'engine': 'Payment',
                'weight': 8,
                'patterns': [
                    r'\b(pay|transfer|deposit|fee|upfront|advance payment)\b',
                    r'\b(cashier’s check|wire transfer)\b',
                    r'\b(send money|pay me|deposit to)\b'
                ],
                'cap': 3
            },
            'B_Urgency': {              # → Urgency Engine
                'engine': 'Urgency',
                'weight': 7,
                'patterns': [
                    r'\b(urgent|immediately|today only|act now|limited time)\b',
                    r'\b(hurry|asap|now or never)\b'
                ],
                'cap': 3
            },
            'C_Personal_Info': {        # → Personal Data Engine
                'engine': 'Personal_Data',
                'weight': 9,
                'patterns': [
                    r'\b(ssn|social security|bank account|credit card|otp|identity verification)\b',
                    r'\b(password|login details|cvv|pin)\b'
                ],
                'cap': 3
            },
            'D_Generic_Email': {        # → Email Domain Engine
                'engine': 'Email_Domain',
                'weight': 5,
                'patterns': [
                    r'\b(gmail\.com|yahoo\.com|outlook\.com|hotmail\.com)\b'
                ],
                'cap': 2
            },
            'E_Suspicious_Attachments_Links': {
                'engine': 'Keyword',    # falls into general Keyword Engine
                'weight': 6,
                'patterns': [
                    r'\b(\.exe|\.zip|\.scr|\.bat|\.vbs)\b',
                    r'\b(bit\.ly|tinyurl|goo\.gl|is\.gd)\b',
                    r'http[s]?://[^\s]+'
                ],
                'cap': 4
            },
            'F_Quick_Hire': {
                'engine': 'Keyword',    # falls into general Keyword Engine
                'weight': 7,
                'patterns': [
                    r'\b(hired immediately|no interview|quick approval)\b',
                    r'\b(start now without|immediate job offer)\b'
                ],
                'cap': 2
            },
            'G_Too_Good_To_Be_True': {  # → Salary Engine
                'engine': 'Salary',
                'weight': 6,
                'patterns': [
                    r'\b(high salary for little work|easy money|guaranteed profit)\b',
                    r'\b(make \d+k|earn big|free money)\b'
                ],
                'cap': 3
            },
            'H_Grammar_Unprofessional': {
                'engine': 'Keyword',    # falls into general Keyword Engine
                'weight': 4,
                'patterns': [
                    r'[A-Z]{5,}',
                    r'!{3,}',
                    r'\b(?!|plz|ur|thx)\b'
                ],
                'cap': 5
            }
        }

        self.escalations = [
            ('A_Money_Request', 'B_Urgency', 15),
            ('C_Personal_Info', 'D_Generic_Email', 20),
            ('A_Money_Request', 'G_Too_Good_To_Be_True', 10),
            ('B_Urgency', 'E_Suspicious_Attachments_Links', 12),
            ('F_Quick_Hire', 'C_Personal_Info', 18)
        ]

        # Final weights as requested (must sum to 1.0)
        self.final_weights = {
            'Keyword':     0.30,
            'Payment':     0.20,
            'Personal_Data': 0.15,
            'Urgency':     0.15,
            'Email_Domain': 0.10,
            'Salary':      0.10
        }

        self.max_raw_per_engine = self._calculate_max_per_engine()

    def _calculate_max_per_engine(self) -> Dict[str, float]:
        max_per_engine = {eng: 0 for eng in self.final_weights}
        for cat in self.categories.values():
            eng = cat['engine']
            max_per_engine[eng] += cat['weight'] * cat['cap']
        return max_per_engine

    def _count_matches(self, text: str, patterns: List[str]) -> int:
        matches = 0
        for pattern in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                matches += 1
        return matches

    def detect(self, text: str) -> Dict:
        text_lower = text.lower()
        category_scores = {}
        triggered = set()
        engine_raw = {eng: 0.0 for eng in self.final_weights}

        # Category scoring
        for cat_name, cat in self.categories.items():
            matches = self._count_matches(text_lower, cat['patterns'])
            capped = min(matches, cat['cap'])
            score = capped * cat['weight']
            category_scores[cat_name] = {
                'matches': matches,
                'capped': capped,
                'score': score
            }
            if capped > 0:
                triggered.add(cat_name)
            engine_raw[cat['engine']] += score

        # Escalation bonuses (applied after category scoring, before weighting)
        bonus = 0
        escalation_details = []
        for c1, c2, pts in self.escalations:
            if c1 in triggered and c2 in triggered:
                bonus += pts
                escalation_details.append(f"{c1} + {c2} → +{pts}")

        # Distribute bonus proportionally to engine weights (simple split)
        if bonus > 0:
            total_engine_weight = sum(self.final_weights.values())
            for eng in engine_raw:
                engine_raw[eng] += bonus * (self.final_weights[eng] / total_engine_weight)

        # Compute weighted final contributions
        engine_contributions = {}
        total_weighted = 0.0
        for eng, raw in engine_raw.items():
            contrib = raw * self.final_weights[eng]
            engine_contributions[eng] = round(contrib, 2)
            total_weighted += contrib

        # Normalize to 0-100
        # (using sum of max weighted values as theoretical maximum)
        max_possible = sum(
            self.max_raw_per_engine[eng] * wgt
            for eng, wgt in self.final_weights.items()
        )
        final_score = min((total_weighted / max_possible) * 100, 100) if max_possible > 0 else 0

        # Classification
        if final_score >= 70:
            classification = "High Risk Scam"
        elif final_score >= 40:
            classification = "Suspicious"
        else:
            classification = "Likely Legitimate"

        return {
            "final_score": round(final_score, 2),
            "classification": classification,
            "engine_scores": engine_contributions,           # weighted contribution
            "raw_engine_scores": {k: round(v, 2) for k, v in engine_raw.items()},
            "escalation_bonus": bonus,
            "escalation_details": escalation_details,
            "category_breakdown": category_scores,
            "total_raw_score_before_weighting": round(total_weighted, 2)
        }

detector = RuleBasedScamDetector()  # singleton instance

@app.post("/detect", response_model=DetectionResult)
async def detect_scam(input_data: TextInput):
    if not input_data.text.strip():
        raise HTTPException(status_code=400, detail="Text cannot be empty")

    result = detector.detect(input_data.text)
    return result

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)