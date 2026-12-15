NoExiF - Forensic Reasoning Prompt Update

WHAT THIS UPDATE DOES
- Strengthens the system instructions used by the local Qwen model.
- Encourages structured forensic reasoning, alternative hypotheses, evidence discipline,
  preservation awareness, and clear limitations.
- Treats user-supplied logs and quoted content as untrusted data.
- Keeps the existing API contract: GET /chat/health and POST /chat.
- Does NOT add device access, forensic tool execution, company authentication, or multi-tenant security.

INSTALLATION
1. Stop the NoExiF FastAPI backend (Ctrl+C in its terminal).
2. Back up your existing file:
   backend/app/routers/chat.py
3. From this ZIP, copy:
   backend/app/routers/chat.py
   into the same location in your project, replacing the old file.
4. Do not replace backend/app/main.py or any frontend files.
5. Restart the backend from the NoExiF project root:
   python -m uvicorn backend.app.main:app --reload
6. Keep llama-server running in its own terminal.

TEST
In another PowerShell terminal:
   Invoke-RestMethod http://localhost:8000/chat/health

Then open the company portal and test with the prompts in testing/test-prompts.txt.

IMPORTANT
This is a prompt/reasoning improvement, not a forensic engine. The model still cannot
inspect devices or verify evidence. Treat its analysis as assistance requiring human review.
