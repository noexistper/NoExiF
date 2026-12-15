import { useCallback, useEffect, useMemo, useState } from "react";
import "./App.css";

const NAVIGATION = [
  { name: "Overview", icon: "◫" },
  { name: "Cases", icon: "▣" },
  { name: "Evidence", icon: "◈" },
  { name: "Analysis", icon: "⌕" },
  { name: "AI Officer", icon: "✳" },
  { name: "Timeline", icon: "◷" },
  { name: "Reports", icon: "▤" },
  { name: "Audit Trail", icon: "≡" },
  { name: "Blockchain Audit", icon: "◇" },
  { name: "Audit Trust", icon: "⌑" },
  { name: "Trust Anchor", icon: "⌑" },
  { name: "Blockchain History", icon: "▤" },
];

const API = "/api";

async function apiRequest(path, options = {}) {
  const response = await fetch(`${API}${path}`, options);
  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json")
    ? await response.json()
    : await response.text();

  if (!response.ok) {
    const message =
      typeof data === "object" && data !== null
        ? data.detail || data.message || `Request failed (${response.status})`
        : data || `Request failed (${response.status})`;
    throw new Error(typeof message === "string" ? message : JSON.stringify(message));
  }

  return data;
}

function formatDate(value) {
  if (!value) return "Not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? String(value)
    : date.toLocaleString();
}

function App() {
  const [activePage, setActivePage] = useState("Overview");
  const [selectedCase, setSelectedCase] = useState(null);

  const [cases, setCases] = useState([]);
  const [totalEvidence, setTotalEvidence] = useState(0);
  const [evidenceItems, setEvidenceItems] = useState([]);
  const [tests, setTests] = useState([]);
  const [reports, setReports] = useState([]);
  const [auditEvents, setAuditEvents] = useState([]);

  const [backendStatus, setBackendStatus] = useState("Checking...");
  const [evidenceStatus, setEvidenceStatus] = useState("Not checked");
  const [loading, setLoading] = useState(true);
  const [pageLoading, setPageLoading] = useState(false);
  const [apiError, setApiError] = useState("");
  const [notice, setNotice] = useState("");

  const [showCreateCase, setShowCreateCase] = useState(false);
  const [caseName, setCaseName] = useState("");
  const [caseDescription, setCaseDescription] = useState("");
  const [investigator, setInvestigator] = useState("");
  const [creatingCase, setCreatingCase] = useState(false);
  const [createCaseError, setCreateCaseError] = useState("");

  const [caseSearch, setCaseSearch] = useState("");
  const [evidenceSearch, setEvidenceSearch] = useState("");
  const [showEvidenceForm, setShowEvidenceForm] = useState(false);
  const [evidenceFile, setEvidenceFile] = useState(null);
  const [evidenceDescription, setEvidenceDescription] = useState("");
  const [uploadingEvidence, setUploadingEvidence] = useState(false);
  const [evidenceError, setEvidenceError] = useState("");

  const [showTestForm, setShowTestForm] = useState(false);
  const [testName, setTestName] = useState("");
  const [forensicArea, setForensicArea] = useState("");
  const [testInvestigator, setTestInvestigator] = useState("");
  const [creatingTest, setCreatingTest] = useState(false);
  const [testError, setTestError] = useState("");

  const [selectedTest, setSelectedTest] = useState(null);
  const [testResultsText, setTestResultsText] = useState('{\n  "summary": "",\n  "findings": [],\n  "limitations": []\n}');
  const [savingResults, setSavingResults] = useState(false);
  const [resultsError, setResultsError] = useState("");

  const [generatingReport, setGeneratingReport] = useState(false);
  const [reportError, setReportError] = useState("");

  const [blockchainCheckpointId, setBlockchainCheckpointId] = useState("");
  const [blockchainBusy, setBlockchainBusy] = useState(false);
  const [blockchainError, setBlockchainError] = useState("");
  const [blockchainAnchorResult, setBlockchainAnchorResult] = useState(null);
  const [blockchainVerifyResult, setBlockchainVerifyResult] = useState(null);

  const [trustAnchorStatus, setTrustAnchorStatus] = useState(null);
  const [blockchainAuditTrustStatus, setBlockchainAuditTrustStatus] = useState(null);
  const [blockchainAuditTrustLoading, setBlockchainAuditTrustLoading] = useState(false);
  const [blockchainAuditTrustError, setBlockchainAuditTrustError] = useState("");
  const [trustAnchorLoading, setTrustAnchorLoading] = useState(false);
  const [trustAnchorError, setTrustAnchorError] = useState("");
  const [trustCheckpoints, setTrustCheckpoints] = useState([]);
  const [trustCheckpointLoading, setTrustCheckpointLoading] = useState(false);
  const [trustCheckpointId, setTrustCheckpointId] = useState("");
  const [trustVerifyResult, setTrustVerifyResult] = useState(null);
  const [trustActionBusy, setTrustActionBusy] = useState(false);

  const [blockchainHistory, setBlockchainHistory] = useState({ records: [], verification_history: [], total: 0 });
  const [blockchainHistoryLoading, setBlockchainHistoryLoading] = useState(false);
  const [blockchainHistoryError, setBlockchainHistoryError] = useState("");

  const loadCases = useCallback(async () => {
    const data = await apiRequest("/cases");
    const list = Array.isArray(data) ? data : data.cases || [];
    setCases(list);
    return list;
  }, []);

  const loadCaseEvidence = useCallback(async (caseNumber) => {
    if (!caseNumber) {
      setEvidenceItems([]);
      return [];
    }
    const data = await apiRequest(`/cases/${encodeURIComponent(caseNumber)}/evidence`);
    const items = data.items || data.evidence || [];
    setEvidenceItems(items);
    return items;
  }, []);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setApiError("");
    try {
      const health = await apiRequest("/health");
      if (health.status !== "healthy") {
        throw new Error("Backend is not reporting a healthy status.");
      }
      setBackendStatus("Running");
      const list = await loadCases();

      const counts = await Promise.all(
        list.map(async (item) => {
          try {
            const data = await apiRequest(
              `/cases/${encodeURIComponent(item.case_number)}/evidence`
            );
            return Number(data.total || (data.items || []).length || 0);
          } catch {
            return 0;
          }
        })
      );
      setTotalEvidence(counts.reduce((sum, count) => sum + count, 0));
      setEvidenceStatus("Available");
    } catch (error) {
      setBackendStatus("Unavailable");
      setEvidenceStatus("Unavailable");
      setApiError(error.message);
    } finally {
      setLoading(false);
    }
  }, [loadCases]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    if (activePage === "Trust Anchor") {
      loadTrustAnchorStatus();
      if (selectedCase?.case_number) {
        loadTrustCheckpoints(selectedCase.case_number);
      } else {
        setTrustCheckpoints([]);
        setTrustCheckpointId("");
      }
    }
    if (activePage === "Blockchain History") {
      loadBlockchainHistory();
    }
    if (activePage === "Audit Trust") {
      loadBlockchainAuditTrustStatus();
    }
  }, [activePage]);

  const loadCaseModules = useCallback(async (caseNumber) => {
    if (!caseNumber) return;
    setPageLoading(true);
    setApiError("");
    try {
      const evidenceData = await apiRequest(
        `/cases/${encodeURIComponent(caseNumber)}/evidence`
      );
      setEvidenceItems(evidenceData.items || evidenceData.evidence || []);

      // Tests and reports are currently created through the API, but no
      // list endpoints are present in the supplied backend contract.
      setTests([]);
      setReports([]);
      setAuditEvents([]);
    } catch (error) {
      setApiError(error.message);
    } finally {
      setPageLoading(false);
    }
  }, []);

  const openCase = (item) => {
    setSelectedCase(item);
    setActivePage("Case Workspace");
    setNotice("");
    loadCaseModules(item.case_number);
  };

  const handleCreateCase = async (event) => {
    event.preventDefault();
    setCreatingCase(true);
    setCreateCaseError("");
    setNotice("");
    try {
      const created = await apiRequest("/cases", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          case_name: caseName.trim(),
          description: caseDescription.trim(),
          investigator: investigator.trim() || "Unassigned",
        }),
      });
      await loadCases();
      setCaseName("");
      setCaseDescription("");
      setInvestigator("");
      setShowCreateCase(false);
      setNotice(`Investigation ${created.case_number || ""} created successfully.`);
      await loadDashboard();
    } catch (error) {
      setCreateCaseError(error.message);
    } finally {
      setCreatingCase(false);
    }
  };

  const handleEvidenceUpload = async (event) => {
    event.preventDefault();
    if (!selectedCase || !evidenceFile) return;
    setUploadingEvidence(true);
    setEvidenceError("");
    setNotice("");
    try {
      const form = new FormData();
      form.append("file", evidenceFile);
      form.append("description", evidenceDescription);
      form.append("investigator", selectedCase.investigator || "Unassigned");

      await apiRequest(
        `/cases/${encodeURIComponent(selectedCase.case_number)}/evidence`,
        { method: "POST", body: form }
      );

      setEvidenceFile(null);
      setEvidenceDescription("");
      setShowEvidenceForm(false);
      await loadCaseEvidence(selectedCase.case_number);
      setNotice("Evidence uploaded and registered. Check its integrity record before relying on it.");
      await loadDashboard();
    } catch (error) {
      setEvidenceError(error.message);
    } finally {
      setUploadingEvidence(false);
    }
  };

  const handleCreateTest = async (event) => {
    event.preventDefault();
    if (!selectedCase) return;
    setCreatingTest(true);
    setTestError("");
    try {
      const data = await apiRequest(
        `/cases/${encodeURIComponent(selectedCase.case_number)}/tests`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            test_name: testName.trim(),
            forensic_area: forensicArea.trim(),
            investigator: testInvestigator.trim() || selectedCase.investigator || "Unassigned",
          }),
        }
      );
      setTests((previous) => [...previous, data]);
      setTestName("");
      setForensicArea("");
      setTestInvestigator("");
      setShowTestForm(false);
      setSelectedTest(data);
      setNotice("Forensic test created. Add its results when the examination is complete.");
    } catch (error) {
      setTestError(error.message);
    } finally {
      setCreatingTest(false);
    }
  };

  const handleSaveResults = async (event) => {
    event.preventDefault();
    if (!selectedCase || !selectedTest) return;
    setSavingResults(true);
    setResultsError("");
    try {
      const results = JSON.parse(testResultsText);
      await apiRequest(
        `/cases/${encodeURIComponent(selectedCase.case_number)}/tests/${encodeURIComponent(selectedTest.test_id)}/results`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            results,
            investigator: selectedTest.investigator || selectedCase.investigator || "Unassigned",
          }),
        }
      );
      setNotice("Forensic test results saved and report generated.");
      setSelectedTest(null);
    } catch (error) {
      setResultsError(
        error instanceof SyntaxError
          ? "Results must be valid JSON."
          : error.message
      );
    } finally {
      setSavingResults(false);
    }
  };

  const handleGenerateReport = async () => {
    if (!selectedCase) return;
    setGeneratingReport(true);
    setReportError("");
    setNotice("");
    try {
      const data = await apiRequest(
        `/cases/${encodeURIComponent(selectedCase.case_number)}/final-report`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            investigator: selectedCase.investigator || "Unassigned",
          }),
        }
      );
      setReports((previous) => [data, ...previous]);
      setNotice("Final investigation report generated successfully.");
    } catch (error) {
      setReportError(error.message);
    } finally {
      setGeneratingReport(false);
    }
  };


  const checkpointIdIsValid = /^ACP-[A-F0-9]{16}$/.test(blockchainCheckpointId.trim());

  const handleBlockchainAnchor = async () => {
    if (!selectedCase || !checkpointIdIsValid || blockchainBusy) return;
    setBlockchainBusy(true);
    setBlockchainError("");
    setBlockchainAnchorResult(null);
    setBlockchainVerifyResult(null);
    setNotice("");
    try {
      const result = await apiRequest(
        `/cases/${encodeURIComponent(selectedCase.case_number)}/audit/blockchain-anchor?checkpoint_id=${encodeURIComponent(blockchainCheckpointId.trim())}`,
        { method: "POST" }
      );
      setBlockchainAnchorResult(result);
      setNotice(result.status === "ALREADY_ANCHORED"
        ? "This checkpoint already has an on-chain commitment."
        : "Checkpoint digest submitted to Base Sepolia.");
    } catch (error) {
      setBlockchainError(error.message);
    } finally {
      setBlockchainBusy(false);
    }
  };

  const handleBlockchainVerify = async () => {
    if (!selectedCase || !checkpointIdIsValid || blockchainBusy) return;
    setBlockchainBusy(true);
    setBlockchainError("");
    setBlockchainVerifyResult(null);
    setNotice("");
    try {
      const result = await apiRequest(
        `/cases/${encodeURIComponent(selectedCase.case_number)}/audit/blockchain-verify?checkpoint_id=${encodeURIComponent(blockchainCheckpointId.trim())}`
      );
      setBlockchainVerifyResult(result);
      setNotice(result.status === "ANCHORED_VALID"
        ? "The local checkpoint digest matches the on-chain commitment."
        : `Blockchain verification result: ${result.status || "Unknown"}.`);
    } catch (error) {
      setBlockchainError(error.message);
    } finally {
      setBlockchainBusy(false);
    }
  };

  const loadBlockchainAuditTrustStatus = async () => {
    setBlockchainAuditTrustLoading(true);
    setBlockchainAuditTrustError("");
    try {
      const result = await apiRequest("/trust-anchor/blockchain-audit/status");
      setBlockchainAuditTrustStatus(result);
    } catch (error) {
      setBlockchainAuditTrustError(error.message);
      setBlockchainAuditTrustStatus(null);
    } finally {
      setBlockchainAuditTrustLoading(false);
    }
  };

  const loadTrustAnchorStatus = async () => {
    setTrustAnchorLoading(true);
    setTrustAnchorError("");
    try {
      const result = await apiRequest("/trust-anchor/status");
      setTrustAnchorStatus(result);
    } catch (error) {
      setTrustAnchorError(error.message);
    } finally {
      setTrustAnchorLoading(false);
    }
  };

  const loadBlockchainHistory = async () => {
    setBlockchainHistoryLoading(true);
    setBlockchainHistoryError("");
    try {
      const result = await apiRequest("/blockchain/transactions");
      setBlockchainHistory({
        ...result,
        records: Array.isArray(result.records) ? result.records : [],
        verification_history: Array.isArray(result.verification_history) ? result.verification_history : [],
        total: Number(result.total || 0),
      });
    } catch (error) {
      setBlockchainHistoryError(error.message);
    } finally {
      setBlockchainHistoryLoading(false);
    }
  };

  const loadTrustCheckpoints = async (caseNumber) => {
    if (!caseNumber) {
      setTrustCheckpoints([]);
      setTrustCheckpointId("");
      setTrustVerifyResult(null);
      return;
    }
    setTrustCheckpointLoading(true);
    setTrustAnchorError("");
    try {
      const result = await apiRequest(
        `/cases/${encodeURIComponent(caseNumber)}/audit/checkpoints`
      );
      const items = Array.isArray(result.checkpoints) ? result.checkpoints : [];
      setTrustCheckpoints(items);
      setTrustCheckpointId(items[0]?.checkpoint_id || "");
      setTrustVerifyResult(null);
    } catch (error) {
      setTrustAnchorError(error.message);
      setTrustCheckpoints([]);
    } finally {
      setTrustCheckpointLoading(false);
    }
  };

  const handleCreateTrustCheckpoint = async () => {
    if (!selectedCase || trustActionBusy) return;
    setTrustActionBusy(true);
    setTrustAnchorError("");
    setTrustVerifyResult(null);
    try {
      const investigatorName = selectedCase.investigator || "Unassigned";
      const result = await apiRequest(
        `/cases/${encodeURIComponent(selectedCase.case_number)}/audit/checkpoint?investigator=${encodeURIComponent(investigatorName)}`,
        { method: "POST" }
      );
      await loadTrustCheckpoints(selectedCase.case_number);
      if (result.checkpoint_id) setTrustCheckpointId(result.checkpoint_id);
      setNotice(`Signed audit checkpoint created: ${result.checkpoint_id || "ID not returned"}. Verify its signature before relying on it.`);
    } catch (error) {
      setTrustAnchorError(error.message);
    } finally {
      setTrustActionBusy(false);
    }
  };

  const handleVerifyTrustCheckpoint = async () => {
    if (!selectedCase || !trustCheckpointId || trustActionBusy) return;
    setTrustActionBusy(true);
    setTrustAnchorError("");
    setTrustVerifyResult(null);
    try {
      const result = await apiRequest(
        `/cases/${encodeURIComponent(selectedCase.case_number)}/audit/verify?checkpoint_id=${encodeURIComponent(trustCheckpointId)}`
      );
      setTrustVerifyResult(result);
      setNotice(`Signature verification result: ${result.status || "Unknown"}.`);
    } catch (error) {
      setTrustAnchorError(error.message);
    } finally {
      setTrustActionBusy(false);
    }
  };

  const filteredCases = useMemo(() => {
    const search = caseSearch.trim().toLowerCase();
    if (!search) return cases;
    return cases.filter((item) =>
      [item.case_name, item.case_number, item.investigator]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(search))
    );
  }, [cases, caseSearch]);

  const filteredEvidence = useMemo(() => {
    const search = evidenceSearch.trim().toLowerCase();
    if (!search) return evidenceItems;
    return evidenceItems.filter((item) =>
      [item.filename, item.evidence_id, item.description, item.sha256]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(search))
    );
  }, [evidenceItems, evidenceSearch]);

  const stats = [
    { label: "Total cases", value: loading ? "..." : apiError ? "—" : cases.length, icon: "▣" },
    { label: "Evidence items", value: loading ? "..." : apiError ? "—" : totalEvidence, icon: "◈" },
    { label: "Forensic analyses", value: "—", icon: "⌕" },
    { label: "Investigation reports", value: "—", icon: "▤" },
  ];

  const services = [
    ["React frontend", "Running"],
    ["FastAPI backend", backendStatus],
    ["Evidence storage", evidenceStatus],
    ["AI engine", "Not connected"],
  ];

  const pageTitle = activePage === "Case Workspace" && selectedCase
    ? selectedCase.case_name
    : activePage;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <img className="brand-icon" src="/noexif-logo.webp" alt="NoExiF logo" />
          <div>
            <h2>NoExiF</h2>
            <span>FORENSIC INTELLIGENCE</span>
          </div>
        </div>

        <div className="workspace-label">WORKSPACE</div>
        <nav>
          {NAVIGATION.map((item) => (
            <button
              key={item.name}
              className={`nav-item ${activePage === item.name || (activePage === "Case Workspace" && item.name === "Cases") ? "active" : ""}`}
              onClick={() => {
                setActivePage(item.name);
                setNotice("");
              }}
            >
              <span className="nav-icon">{item.icon}</span>
              {item.name}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-indicator">
            <span className={`status-dot ${backendStatus !== "Running" ? "offline" : ""}`} />
            <div>
              <strong>{backendStatus === "Running" ? "System operational" : "System status"}</strong>
              <span>Local workstation</span>
            </div>
          </div>
          <div className="version">NoExiF v0.2.0</div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb">
            Workspace <span>/</span> {pageTitle}
          </div>
          <div className="topbar-right">
            <span className="environment">DEVELOPMENT</span>
            <div className="user-avatar">N</div>
          </div>
        </header>

        <section className="page-content">
          <div className="page-heading">
            <div>
              <p className="eyebrow">INVESTIGATION WORKSPACE</p>
              <h1>{pageTitle}</h1>
              <p className="subtitle">AI-powered digital forensic investigation platform.</p>
            </div>

            {activePage === "Cases" && (
              <button className="primary-button" onClick={() => { setCreateCaseError(""); setShowCreateCase(true); }}>
                + New investigation
              </button>
            )}
          </div>

          {notice && <div className="notice-banner">{notice}</div>}
          {apiError && activePage !== "Overview" && <div className="error-banner">{apiError}</div>}

          {showCreateCase && (
            <div className="modal-overlay" role="presentation">
              <div className="modal" role="dialog" aria-modal="true" aria-labelledby="create-case-title">
                <div className="modal-header">
                  <div>
                    <p className="eyebrow">CASE MANAGEMENT</p>
                    <h2 id="create-case-title">New investigation</h2>
                    <p className="modal-description">Create a new digital forensic investigation case.</p>
                  </div>
                  <button className="modal-close" onClick={() => setShowCreateCase(false)} disabled={creatingCase} aria-label="Close">×</button>
                </div>
                <form onSubmit={handleCreateCase}>
                  <label htmlFor="case-name">Investigation name *</label>
                  <input id="case-name" value={caseName} onChange={(event) => setCaseName(event.target.value)} maxLength={200} required placeholder="e.g. Corporate Data Breach Investigation" />
                  <label htmlFor="case-description">Description</label>
                  <textarea id="case-description" value={caseDescription} onChange={(event) => setCaseDescription(event.target.value)} maxLength={2000} rows={4} placeholder="Describe the purpose and scope of this investigation..." />
                  <label htmlFor="case-investigator">Investigator</label>
                  <input id="case-investigator" value={investigator} onChange={(event) => setInvestigator(event.target.value)} maxLength={200} placeholder="Investigator name" />
                  {createCaseError && <div className="form-error">{createCaseError}</div>}
                  <div className="modal-actions">
                    <button type="button" className="secondary-button" onClick={() => setShowCreateCase(false)} disabled={creatingCase}>Cancel</button>
                    <button type="submit" className="primary-button" disabled={creatingCase || !caseName.trim()}>{creatingCase ? "Creating..." : "Create investigation"}</button>
                  </div>
                </form>
              </div>
            </div>
          )}

          {showEvidenceForm && (
            <div className="modal-overlay">
              <div className="modal" role="dialog" aria-modal="true">
                <div className="modal-header">
                  <div>
                    <p className="eyebrow">EVIDENCE ACQUISITION</p>
                    <h2>Upload evidence</h2>
                    <p className="modal-description">Upload a file to the selected investigation.</p>
                  </div>
                  <button className="modal-close" onClick={() => setShowEvidenceForm(false)} disabled={uploadingEvidence} aria-label="Close">×</button>
                </div>
                <form onSubmit={handleEvidenceUpload}>
                  <label htmlFor="evidence-file">Evidence file *</label>
                  <input id="evidence-file" type="file" onChange={(event) => setEvidenceFile(event.target.files?.[0] || null)} required />
                  <label htmlFor="evidence-description">Description</label>
                  <textarea id="evidence-description" value={evidenceDescription} onChange={(event) => setEvidenceDescription(event.target.value)} rows={3} maxLength={2000} placeholder="Describe this evidence item..." />
                  <p className="form-hint">The current API upload limit is 100 MB. Keep the original evidence separately preserved.</p>
                  {evidenceError && <div className="form-error">{evidenceError}</div>}
                  <div className="modal-actions">
                    <button type="button" className="secondary-button" onClick={() => setShowEvidenceForm(false)} disabled={uploadingEvidence}>Cancel</button>
                    <button type="submit" className="primary-button" disabled={uploadingEvidence || !evidenceFile}>{uploadingEvidence ? "Uploading..." : "Upload evidence"}</button>
                  </div>
                </form>
              </div>
            </div>
          )}

          {showTestForm && (
            <div className="modal-overlay">
              <div className="modal" role="dialog" aria-modal="true">
                <div className="modal-header">
                  <div>
                    <p className="eyebrow">FORENSIC EXAMINATION</p>
                    <h2>Create forensic test</h2>
                    <p className="modal-description">Register an examination under this case.</p>
                  </div>
                  <button className="modal-close" onClick={() => setShowTestForm(false)} disabled={creatingTest} aria-label="Close">×</button>
                </div>
                <form onSubmit={handleCreateTest}>
                  <label htmlFor="test-name">Test name *</label>
                  <input id="test-name" value={testName} onChange={(event) => setTestName(event.target.value)} required maxLength={200} placeholder="e.g. File metadata examination" />
                  <label htmlFor="forensic-area">Forensic area *</label>
                  <input id="forensic-area" value={forensicArea} onChange={(event) => setForensicArea(event.target.value)} required maxLength={100} placeholder="e.g. File System Forensics" />
                  <label htmlFor="test-investigator">Investigator</label>
                  <input id="test-investigator" value={testInvestigator} onChange={(event) => setTestInvestigator(event.target.value)} maxLength={200} placeholder={selectedCase?.investigator || "Unassigned"} />
                  {testError && <div className="form-error">{testError}</div>}
                  <div className="modal-actions">
                    <button type="button" className="secondary-button" onClick={() => setShowTestForm(false)} disabled={creatingTest}>Cancel</button>
                    <button type="submit" className="primary-button" disabled={creatingTest || !testName.trim() || !forensicArea.trim()}>{creatingTest ? "Creating..." : "Create test"}</button>
                  </div>
                </form>
              </div>
            </div>
          )}

          {selectedTest && (
            <div className="modal-overlay">
              <div className="modal modal-wide" role="dialog" aria-modal="true">
                <div className="modal-header">
                  <div>
                    <p className="eyebrow">TEST RESULTS</p>
                    <h2>{selectedTest.test_name || selectedTest.test_id || "Forensic test"}</h2>
                    <p className="modal-description">Enter structured JSON results for this examination.</p>
                  </div>
                  <button className="modal-close" onClick={() => setSelectedTest(null)} aria-label="Close">×</button>
                </div>
                <form onSubmit={handleSaveResults}>
                  <label htmlFor="test-results">Analysis results (JSON) *</label>
                  <textarea id="test-results" className="code-textarea" rows={12} value={testResultsText} onChange={(event) => setTestResultsText(event.target.value)} spellCheck="false" />
                  <p className="form-hint">Record methods, observations, findings and limitations. Do not describe unverified AI output as fact.</p>
                  {resultsError && <div className="form-error">{resultsError}</div>}
                  <div className="modal-actions">
                    <button type="button" className="secondary-button" onClick={() => setSelectedTest(null)} disabled={savingResults}>Cancel</button>
                    <button type="submit" className="primary-button" disabled={savingResults}>{savingResults ? "Saving..." : "Save results"}</button>
                  </div>
                </form>
              </div>
            </div>
          )}


          {activePage === "Overview" && (
            <>
              <div className="welcome-panel">
                <div>
                  <p className="eyebrow">NOEXIF INVESTIGATION SYSTEM</p>
                  <h2>Digital evidence. Intelligent investigations.</h2>
                  <p>Manage forensic cases, preserve evidence and investigate digital artefacts from one workspace.</p>
                </div>
                <div className="welcome-symbol">N</div>
              </div>

              <div className="section-heading">
                <h2>Investigation overview</h2>
                <span>Live workspace statistics</span>
              </div>

              <div className="stats-grid">
                {stats.map((stat) => (
                  <div className="stat-card" key={stat.label}>
                    <div className="stat-top"><span>{stat.label}</span><span className="stat-icon">{stat.icon}</span></div>
                    <h3>{stat.value}</h3>
                    <p>{loading ? "Loading..." : apiError ? "Data unavailable" : stat.value === "—" ? "Module not yet connected" : "Live backend data"}</p>
                  </div>
                ))}
              </div>

              <div className="content-grid">
                <div className="panel recent-panel">
                  <div className="panel-heading">
                    <div><h2>Recent investigations</h2><p>Your latest investigation cases</p></div>
                    <button className="text-button" onClick={() => setActivePage("Cases")}>View cases →</button>
                  </div>
                  {loading ? (
                    <div className="empty-state"><h3>Loading investigations...</h3></div>
                  ) : apiError ? (
                    <div className="empty-state"><h3>Unable to load investigations</h3><p>{apiError}</p></div>
                  ) : cases.length === 0 ? (
                    <div className="empty-state"><div className="empty-icon">▣</div><h3>No investigations yet</h3><p>Create your first investigation to get started.</p></div>
                  ) : (
                    <div className="case-list">
                      {cases.slice(0, 5).map((item) => (
                        <button className="recent-case-row" key={item.case_number} onClick={() => openCase(item)}>
                          <span><strong>{item.case_name || "Untitled investigation"}</strong><small>{item.case_number}</small></span>
                          <span className="service-status online">Open →</span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                <div className="panel system-panel">
                  <div className="panel-heading"><div><h2>System status</h2><p>Workstation services</p></div></div>
                  {services.map(([name, status]) => (
                    <div className="service-row" key={name}>
                      <span>{name}</span>
                      <span className={status === "Running" || status === "Available" ? "service-status online" : "service-status"}>{status}</span>
                    </div>
                  ))}
                </div>
              </div>
              <div className="page-actions"><button className="secondary-button" onClick={loadDashboard}>Refresh dashboard</button></div>
            </>
          )}

          {activePage === "Cases" && (
            <div className="cases-workspace">
              <div className="cases-toolbar">
                <div><h2>All investigations</h2><p>Manage and review your forensic cases.</p></div>
                <span className="case-count">{loading ? "Loading..." : `${cases.length} cases`}</span>
              </div>
              <input className="case-search" type="search" placeholder="Search by case number, name or investigator..." value={caseSearch} onChange={(event) => setCaseSearch(event.target.value)} />
              {loading ? (
                <div className="panel empty-state"><h3>Loading investigations...</h3></div>
              ) : apiError ? (
                <div className="panel empty-state"><h3>Unable to load cases</h3><p>{apiError}</p><button className="secondary-button" onClick={loadDashboard}>Retry</button></div>
              ) : filteredCases.length === 0 ? (
                <div className="panel empty-state"><div className="empty-icon">▣</div><h3>{cases.length === 0 ? "No investigations yet" : "No matching investigations"}</h3><p>{cases.length === 0 ? "Create your first investigation to get started." : "Try another search term."}</p></div>
              ) : (
                <div className="panel cases-table-panel">
                  <div className="cases-table-scroll">
                    <table className="cases-table">
                      <thead><tr><th>Case number</th><th>Investigation</th><th>Investigator</th><th>Status</th><th>Action</th></tr></thead>
                      <tbody>
                        {filteredCases.map((item) => (
                          <tr key={item.case_number}>
                            <td className="case-number">{item.case_number || "—"}</td>
                            <td><strong>{item.case_name || "Untitled investigation"}</strong><p className="case-description">{item.description || "No description"}</p></td>
                            <td>{item.investigator || "Unassigned"}</td>
                            <td><span className="case-status">{item.status || "Open"}</span></td>
                            <td><button className="open-case-button" onClick={() => openCase(item)}>Open case →</button></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}

          {activePage === "Case Workspace" && selectedCase && (
            <div className="case-workspace">
              <button className="text-button back-button" onClick={() => { setActivePage("Cases"); setSelectedCase(null); }}>← Back to investigations</button>
              <div className="case-hero panel">
                <div><p className="eyebrow">INVESTIGATION CASE</p><h2>{selectedCase.case_name}</h2><p>{selectedCase.case_number}</p></div>
                <span className="case-status">{selectedCase.status || "Open"}</span>
              </div>
              <div className="case-info-grid">
                <div className="panel case-info-card"><span>Case number</span><strong>{selectedCase.case_number}</strong></div>
                <div className="panel case-info-card"><span>Investigator</span><strong>{selectedCase.investigator || "Unassigned"}</strong></div>
                <div className="panel case-info-card"><span>Evidence items</span><strong>{evidenceItems.length}</strong></div>
              </div>
              <div className="panel case-description-panel"><h3>Investigation description</h3><p>{selectedCase.description || "No description provided."}</p></div>

              <div className="section-heading"><h2>Investigation modules</h2><span>Case-specific operations</span></div>
              <div className="case-module-grid">
                <button className="panel case-module-card" onClick={() => setActivePage("Evidence")}><span className="module-icon">◈</span><h3>Evidence Management</h3><p>Acquire, preserve and verify digital evidence.</p><span className="module-count">{evidenceItems.length} evidence items</span></button>
                <button className="panel case-module-card" onClick={() => setActivePage("Analysis")}><span className="module-icon">⌕</span><h3>Forensic Tests</h3><p>Register examinations and save structured results.</p><span className="module-count">Create and record tests</span></button>
                <button className="panel case-module-card" onClick={() => setActivePage("Audit Trail")}><span className="module-icon">≡</span><h3>Audit Trail</h3><p>Review recorded investigation activities.</p><span className="module-count">Audit viewer pending API endpoint</span></button>
                <button className="panel case-module-card" onClick={() => setActivePage("Reports")}><span className="module-icon">▤</span><h3>Final Report</h3><p>Generate a consolidated investigation report.</p><span className="module-count">Generate report</span></button>
              </div>
              {pageLoading && <p className="form-hint">Loading case records...</p>}
            </div>
          )}

          {activePage === "Evidence" && (
            <div className="module-page">
              <div className="module-toolbar">
                <div><h2>Evidence management</h2><p>{selectedCase ? `Case: ${selectedCase.case_number}` : "Open a case to manage its evidence."}</p></div>
                {selectedCase && <button className="primary-button" onClick={() => { setEvidenceError(""); setShowEvidenceForm(true); }}>+ Upload evidence</button>}
              </div>
              {!selectedCase ? (
                <div className="panel empty-state"><h3>Select an investigation first</h3><button className="secondary-button" onClick={() => setActivePage("Cases")}>Go to cases</button></div>
              ) : (
                <>
                  <input className="case-search" type="search" placeholder="Search evidence..." value={evidenceSearch} onChange={(event) => setEvidenceSearch(event.target.value)} />
                  {evidenceItems.length === 0 ? (
                    <div className="panel empty-state"><div className="empty-icon">◈</div><h3>No evidence registered</h3><p>Upload a file to begin evidence acquisition for this case.</p></div>
                  ) : (
                    <div className="panel cases-table-panel"><div className="cases-table-scroll"><table className="cases-table"><thead><tr><th>Evidence ID</th><th>Filename</th><th>Size</th><th>SHA-256</th><th>Integrity</th></tr></thead><tbody>
                      {filteredEvidence.map((item) => (
                        <tr key={item.evidence_id}><td className="case-number">{item.evidence_id}</td><td><strong>{item.filename}</strong><p className="case-description">{item.description || "No description"}</p></td><td>{item.file_size_bytes != null ? `${(item.file_size_bytes / 1024).toFixed(1)} KB` : "—"}</td><td className="hash-cell" title={item.sha256}>{item.sha256 || "—"}</td><td><span className={item.integrity_verified ? "case-status" : "warning-status"}>{item.integrity_verified ? "Verified on acquisition" : "Not verified"}</span></td></tr>
                      ))}
                    </tbody></table></div></div>
                  )}
                  <p className="form-hint">The current interface displays integrity verification performed during acquisition. A separate re-verification endpoint is not yet available in the supplied API.</p>
                </>
              )}
            </div>
          )}

          {activePage === "Analysis" && (
            <div className="module-page">
              <div className="module-toolbar"><div><h2>Forensic analysis</h2><p>{selectedCase ? `Case: ${selectedCase.case_number}` : "Create and record forensic examinations."}</p></div>{selectedCase && <button className="primary-button" onClick={() => { setTestError(""); setShowTestForm(true); }}>+ Create forensic test</button>}</div>
              {!selectedCase ? (
                <div className="panel empty-state"><h3>Select an investigation first</h3><button className="secondary-button" onClick={() => setActivePage("Cases")}>Go to cases</button></div>
              ) : (
                <div className="panel module-info-panel"><h3>Forensic test registration</h3><p>Create a test record for a defined forensic area. After examination, save structured results with methods, findings and limitations.</p><div className="module-note">Test creation and result submission are connected to the existing API. A test-list endpoint is not currently available, so historical tests are not yet loaded here.</div></div>
              )}
            </div>
          )}

          {activePage === "Reports" && (
            <div className="module-page">
              <div className="module-toolbar"><div><h2>Investigation reports</h2><p>{selectedCase ? `Case: ${selectedCase.case_number}` : "Generate a consolidated report for a case."}</p></div>{selectedCase && <button className="primary-button" onClick={handleGenerateReport} disabled={generatingReport}>{generatingReport ? "Generating..." : "Generate final report"}</button>}</div>
              {!selectedCase ? (
                <div className="panel empty-state"><h3>Select an investigation first</h3><button className="secondary-button" onClick={() => setActivePage("Cases")}>Go to cases</button></div>
              ) : (
                <div className="panel module-info-panel"><h3>Final investigation report</h3><p>Generate a versioned Markdown report from completed forensic tests currently recorded for this case.</p>{reportError && <div className="form-error">{reportError}</div>}{reports.length > 0 && <div className="notice-banner">Report generated. The API response has been received; report download/view support requires a report retrieval endpoint.</div>}</div>
              )}
            </div>
          )}

          {activePage === "Blockchain Audit" && (
            <div className="module-page blockchain-page">
              <div className="module-toolbar">
                <div>
                  <h2>Blockchain audit anchor</h2>
                  <p>Anchor and verify signed audit-checkpoint digests on Base Sepolia.</p>
                </div>
                <span className="blockchain-network">BASE SEPOLIA · TESTNET</span>
              </div>

              <div className="panel blockchain-warning">
                <strong>Before anchoring</strong>
                <p>First create the audit checkpoint and separately verify its Ed25519 signature using the Audit Trust Anchor verification endpoint. The blockchain anchor endpoint currently checks the checkpoint identity and digest; it does not perform that signature verification itself.</p>
                <p>Only the opaque anchor ID and checkpoint digest are written on-chain. Evidence files, filenames, event contents and personal case details are not submitted.</p>
              </div>

              <div className="panel blockchain-form-panel">
                <div className="blockchain-field">
                  <label htmlFor="blockchain-case">Investigation</label>
                  <select
                    id="blockchain-case"
                    value={selectedCase?.case_number || ""}
                    onChange={(event) => {
                      const chosen = cases.find((item) => item.case_number === event.target.value) || null;
                      setSelectedCase(chosen);
                      setBlockchainAnchorResult(null);
                      setBlockchainVerifyResult(null);
                      setBlockchainError("");
                      setBlockchainCheckpointId("");
                    }}
                  >
                    <option value="">Select an investigation</option>
                    {cases.map((item) => (
                      <option key={item.case_number} value={item.case_number}>
                        {item.case_number} — {item.case_name || "Untitled investigation"}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="blockchain-field">
                  <label htmlFor="blockchain-checkpoint">Audit checkpoint ID</label>
                  <input
                    id="blockchain-checkpoint"
                    value={blockchainCheckpointId}
                    onChange={(event) => {
                      setBlockchainCheckpointId(event.target.value.toUpperCase());
                      setBlockchainAnchorResult(null);
                      setBlockchainVerifyResult(null);
                      setBlockchainError("");
                    }}
                    placeholder="ACP-XXXXXXXXXXXXXXXX"
                    spellCheck="false"
                    autoComplete="off"
                  />
                  <span className="blockchain-help">Format: ACP- followed by 16 hexadecimal characters.</span>
                </div>
                {blockchainError && <div className="form-error">{blockchainError}</div>}
                {blockchainCheckpointId.trim() && !checkpointIdIsValid && (
                  <div className="form-error">Enter a checkpoint ID in the format ACP- followed by 16 hexadecimal characters.</div>
                )}
                <div className="blockchain-actions">
                  <button className="primary-button" onClick={handleBlockchainAnchor} disabled={!selectedCase || !checkpointIdIsValid || blockchainBusy}>
                    {blockchainBusy ? "Working..." : "Anchor checkpoint"}
                  </button>
                  <button className="secondary-button" onClick={handleBlockchainVerify} disabled={!selectedCase || !checkpointIdIsValid || blockchainBusy}>
                    Verify on blockchain
                  </button>
                </div>
                {!selectedCase && <p className="blockchain-help">Select an investigation to continue.</p>}
              </div>

              {blockchainAnchorResult && (
                <div className="panel blockchain-result-panel">
                  <div className="blockchain-result-heading"><h3>Anchor response</h3><span className="blockchain-status">{blockchainAnchorResult.status || "RESPONSE RECEIVED"}</span></div>
                  <div className="blockchain-data-grid">
                    <div><span>Checkpoint</span><strong>{blockchainAnchorResult.checkpoint_id || blockchainCheckpointId}</strong></div>
                    <div><span>Chain ID</span><strong>{blockchainAnchorResult.chain_id ?? "Not returned"}</strong></div>
                    <div><span>Block number</span><strong>{blockchainAnchorResult.block_number ?? "Not returned"}</strong></div>
                    <div><span>Anchor ID</span><strong className="blockchain-mono">{blockchainAnchorResult.anchor_id || "Not returned"}</strong></div>
                    <div className="blockchain-wide"><span>Checkpoint digest</span><strong className="blockchain-mono">{blockchainAnchorResult.checkpoint_digest || "Not returned"}</strong></div>
                    <div className="blockchain-wide"><span>Transaction</span><strong className="blockchain-mono">{blockchainAnchorResult.transaction_hash || "Not returned (for example, already anchored)"}</strong></div>
                    <div className="blockchain-wide"><span>Contract</span><strong className="blockchain-mono">{blockchainAnchorResult.contract_address || "Not returned"}</strong></div>
                  </div>
                  {blockchainAnchorResult.explorer_url && <a className="blockchain-link" href={blockchainAnchorResult.explorer_url} target="_blank" rel="noreferrer">View transaction in block explorer</a>}
                </div>
              )}

              {blockchainVerifyResult && (
                <div className="panel blockchain-result-panel">
                  <div className="blockchain-result-heading"><h3>Verification response</h3><span className={`blockchain-status ${blockchainVerifyResult.status === "ANCHORED_VALID" ? "is-valid" : ""}`}>{blockchainVerifyResult.status || "RESPONSE RECEIVED"}</span></div>
                  <div className="blockchain-data-grid">
                    <div><span>Checkpoint</span><strong>{blockchainVerifyResult.checkpoint_id || blockchainCheckpointId}</strong></div>
                    <div><span>Chain ID</span><strong>{blockchainVerifyResult.chain_id ?? "Not returned"}</strong></div>
                    <div className="blockchain-wide"><span>Anchor ID</span><strong className="blockchain-mono">{blockchainVerifyResult.anchor_id || "Not returned"}</strong></div>
                    <div className="blockchain-wide"><span>Local digest</span><strong className="blockchain-mono">{blockchainVerifyResult.local_digest || "Not returned"}</strong></div>
                    <div className="blockchain-wide"><span>On-chain digest</span><strong className="blockchain-mono">{blockchainVerifyResult.on_chain_digest || "Not returned"}</strong></div>
                  </div>
                  {blockchainVerifyResult.status === "ANCHORED_VALID" && <div className="blockchain-success-note">The local checkpoint digest matches the digest recorded on Base Sepolia. This check does not replace Ed25519 signature verification.</div>}
                  {blockchainVerifyResult.status && blockchainVerifyResult.status !== "ANCHORED_VALID" && <div className="blockchain-note">Review this status before relying on the checkpoint. A non-valid status is not proof of integrity.</div>}
                </div>
              )}
            </div>
          )}

          {activePage === "Blockchain History" && (
            <div className="module-page blockchain-history-page">
              <div className="module-toolbar">
                <div>
                  <h2>Blockchain transaction history</h2>
                  <p>Locally recorded blockchain anchors and on-chain digest verification attempts.</p>
                </div>
                <button className="secondary-button" onClick={loadBlockchainHistory} disabled={blockchainHistoryLoading}>
                  {blockchainHistoryLoading ? "Refreshing..." : "Refresh history"}
                </button>
              </div>

              {blockchainHistoryError && <div className="form-error">{blockchainHistoryError}</div>}

              <div className="stats-grid blockchain-history-stats">
                <div className="stat-card"><div className="stat-top">Recorded transactions <span className="stat-icon">◇</span></div><h3>{blockchainHistory.total}</h3><p>Saved in the local transaction registry</p></div>
                <div className="stat-card"><div className="stat-top">Verification attempts <span className="stat-icon">✓</span></div><h3>{blockchainHistory.verification_history.length}</h3><p>Recorded on-chain digest checks</p></div>
              </div>

              <section className="panel blockchain-history-panel">
                <div className="trust-section-heading">
                  <div><h3>Transaction records</h3><p>Only transactions captured after registry installation appear here.</p></div>
                  <span className="blockchain-network">LOCAL REGISTRY</span>
                </div>
                {blockchainHistoryLoading ? (
                  <div className="trust-empty">Loading transaction history...</div>
                ) : blockchainHistory.records.length === 0 ? (
                  <div className="trust-empty">No transactions have been recorded yet. Future successful blockchain anchors will appear here. Existing on-chain transactions are not automatically imported.</div>
                ) : (
                  <div className="blockchain-history-list">
                    {blockchainHistory.records.map((record, index) => (
                      <article className="blockchain-history-record" key={record.transaction_hash || `${record.checkpoint_id || "record"}-${index}`}>
                        <div className="blockchain-history-record-head">
                          <strong>{record.case_number || "Case not recorded"}</strong>
                          <span className={`blockchain-status ${record.receipt_status === 1 ? "is-valid" : ""}`}>{record.confirmation_status || record.status || "RECORDED"}</span>
                        </div>
                        <div className="blockchain-data-grid">
                          <div><span>Checkpoint</span><strong>{record.checkpoint_id || "Not recorded"}</strong></div>
                          <div><span>Chain ID</span><strong>{record.chain_id ?? "Not recorded"}</strong></div>
                          <div><span>Block number</span><strong>{record.block_number ?? "Pending / not recorded"}</strong></div>
                          <div><span>Receipt status</span><strong>{record.receipt_status === 1 ? "Successful" : record.receipt_status === 0 ? "Failed" : "Not recorded"}</strong></div>
                          <div className="blockchain-wide"><span>Transaction hash</span><strong className="blockchain-mono">{record.transaction_hash || "Not recorded"}</strong></div>
                          <div className="blockchain-wide"><span>Checkpoint digest</span><strong className="blockchain-mono">{record.checkpoint_digest || "Not recorded"}</strong></div>
                          <div className="blockchain-wide"><span>Contract</span><strong className="blockchain-mono">{record.contract_address || "Not recorded"}</strong></div>
                          <div><span>First recorded</span><strong>{formatDate(record.first_recorded_at)}</strong></div>
                          <div><span>Last updated</span><strong>{formatDate(record.last_updated_at)}</strong></div>
                        </div>
                        {record.explorer_url && <a className="blockchain-link" href={record.explorer_url} target="_blank" rel="noreferrer">Open transaction in block explorer</a>}
                      </article>
                    ))}
                  </div>
                )}
              </section>

              <section className="panel blockchain-history-panel">
                <div className="trust-section-heading"><div><h3>Verification history</h3><p>Results returned by the blockchain digest verification endpoint.</p></div></div>
                {blockchainHistory.verification_history.length === 0 ? (
                  <div className="trust-empty">No verification attempts have been recorded yet.</div>
                ) : (
                  <div className="blockchain-history-list">
                    {blockchainHistory.verification_history.map((item, index) => (
                      <article className="blockchain-history-record" key={`${item.checkpoint_id || "verification"}-${item.verified_at || index}`}>
                        <div className="blockchain-history-record-head"><strong>{item.case_number || "Case not recorded"}</strong><span className={`blockchain-status ${item.status === "ANCHORED_VALID" ? "is-valid" : ""}`}>{item.status || "UNKNOWN"}</span></div>
                        <div className="blockchain-data-grid">
                          <div><span>Checkpoint</span><strong>{item.checkpoint_id || "Not recorded"}</strong></div>
                          <div><span>Chain ID</span><strong>{item.chain_id ?? "Not recorded"}</strong></div>
                          <div className="blockchain-wide"><span>Verified at</span><strong>{formatDate(item.verified_at)}</strong></div>
                          <div className="blockchain-wide"><span>Local digest</span><strong className="blockchain-mono">{item.local_digest || "Not recorded"}</strong></div>
                          <div className="blockchain-wide"><span>On-chain digest</span><strong className="blockchain-mono">{item.on_chain_digest || "Not recorded"}</strong></div>
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </section>
              <div className="blockchain-note">This page displays locally recorded metadata. An empty history does not mean the blockchain has no prior transactions.</div>
            </div>
          )}

          {activePage === "Audit Trust" && (
            <div className="module-page audit-trust-page">
              <div className="module-toolbar">
                <div>
                  <h2>Blockchain audit trust integrity</h2>
                  <p>Read-only verification of the signed audit head, registry and trusted signing keys.</p>
                </div>
                <button className="secondary-button" onClick={loadBlockchainAuditTrustStatus} disabled={blockchainAuditTrustLoading}>
                  {blockchainAuditTrustLoading ? "Verifying..." : "Refresh verification"}
                </button>
              </div>

              {blockchainAuditTrustError && <div className="form-error">{blockchainAuditTrustError}</div>}

              <div className="trust-status-banner audit-trust-banner">
                <div>
                  <span className="trust-label">Audit integrity</span>
                  <strong className={`trust-state ${blockchainAuditTrustStatus?.status === "HEALTHY" ? "is-healthy" : "is-warning"}`}>
                    {blockchainAuditTrustLoading ? "VERIFYING" : (blockchainAuditTrustStatus?.status || "NOT CHECKED")}
                  </strong>
                </div>
                <p>
                  {blockchainAuditTrustStatus?.sensitive_blockchain_writes_allowed === true
                    ? "The signed audit history currently verifies. Sensitive blockchain registry writes are permitted by the integrity gate."
                    : "Integrity has not been confirmed. Sensitive blockchain registry writes must remain blocked until verification succeeds."}
                </p>
              </div>

              <div className="trust-data-grid audit-trust-grid">
                <div className="panel trust-data-card"><span>Signed-head sequence</span><strong>{blockchainAuditTrustStatus?.sequence ?? "Not available"}</strong></div>
                <div className="panel trust-data-card"><span>Key rotations</span><strong>{blockchainAuditTrustStatus?.rotation_count ?? "Not available"}</strong></div>
                <div className="panel trust-data-card"><span>Write permission</span><strong>{blockchainAuditTrustStatus ? (blockchainAuditTrustStatus.sensitive_blockchain_writes_allowed ? "Allowed" : "Blocked") : "Not checked"}</strong></div>
                <div className="panel trust-data-card"><span>Verification mode</span><strong>{blockchainAuditTrustStatus?.verification_mode || "Not available"}</strong></div>
                <div className="panel trust-data-card audit-trust-wide"><span>Active public key ID</span><strong className="blockchain-mono">{blockchainAuditTrustStatus?.active_key_id || "Not available"}</strong></div>
                <div className="panel trust-data-card audit-trust-wide"><span>Signed audit-head hash</span><strong className="blockchain-mono">{blockchainAuditTrustStatus?.head_hash || "Not available"}</strong></div>
                <div className="panel trust-data-card audit-trust-wide"><span>Anchor location</span><strong className="blockchain-mono">{blockchainAuditTrustStatus?.anchor_root || "Not available"}</strong></div>
                <div className="panel trust-data-card audit-trust-wide"><span>Last verification</span><strong>{formatDate(blockchainAuditTrustStatus?.checked_at)}</strong></div>
              </div>

              <div className="panel audit-trust-details">
                <h3>Verification checks</h3>
                {blockchainAuditTrustStatus?.checks && Object.keys(blockchainAuditTrustStatus.checks).length ? (
                  <div className="audit-trust-checks">
                    {Object.entries(blockchainAuditTrustStatus.checks).map(([name, passed]) => (
                      <div key={name} className="audit-trust-check-row">
                        <span>{name.replaceAll("_", " ")}</span>
                        <strong className={passed ? "audit-check-pass" : "audit-check-fail"}>{passed ? "PASS" : "FAIL"}</strong>
                      </div>
                    ))}
                  </div>
                ) : <p className="audit-trust-muted">No verification checks are available. Refresh to request a new result.</p>}
              </div>

              {(blockchainAuditTrustStatus?.errors?.length > 0 || blockchainAuditTrustStatus?.warnings?.length > 0) && (
                <div className="panel audit-trust-details">
                  <h3>Warnings and errors</h3>
                  {blockchainAuditTrustStatus.errors?.map((item, index) => (
                    <div className="audit-trust-message is-error" key={`error-${index}`}>
                      <strong>{item.code || "AUDIT_ERROR"}</strong>
                      <span>{item.message || item.error_type || "Verification error"}</span>
                    </div>
                  ))}
                  {blockchainAuditTrustStatus.warnings?.map((item, index) => (
                    <div className="audit-trust-message is-warning" key={`warning-${index}`}>
                      <strong>{item.code || "AUDIT_WARNING"}</strong>
                      <span>{item.message || "Verification warning"}</span>
                    </div>
                  ))}
                </div>
              )}
              <div className="blockchain-note">This page performs a fresh, read-only public-key verification. It never displays or exports private signing-key material.</div>
            </div>
          )}

          {activePage === "Trust Anchor" && (
            <div className="module-page trust-anchor-page">
              <div className="module-toolbar">
                <div>
                  <h2>Trust Anchor management</h2>
                  <p>Inspect the local signing identity and verify signed audit checkpoints.</p>
                </div>
                <button className="secondary-button" onClick={loadTrustAnchorStatus} disabled={trustAnchorLoading}>
                  {trustAnchorLoading ? "Refreshing..." : "Refresh status"}
                </button>
              </div>

              {trustAnchorError && <div className="form-error">{trustAnchorError}</div>}

              <div className="trust-status-banner">
                <div>
                  <span className="trust-label">Signing identity status</span>
                  <strong className={`trust-state ${trustAnchorStatus?.status === "HEALTHY" ? "is-healthy" : "is-warning"}`}>
                    {trustAnchorLoading ? "CHECKING" : (trustAnchorStatus?.status || "NOT CHECKED")}
                  </strong>
                </div>
                <p>
                  This status checks whether the backend account can access the DPAPI-protected
                  Ed25519 signing key and whether it matches the stored public key. It does not
                  verify any individual checkpoint.
                </p>
              </div>

              <div className="trust-data-grid">
                <div className="panel trust-data-card"><span>Windows backend account</span><strong>{trustAnchorStatus?.windows_account || "Not available"}</strong></div>
                <div className="panel trust-data-card"><span>Protection</span><strong>{trustAnchorStatus?.protection || "Not available"}</strong></div>
                <div className="panel trust-data-card"><span>Signature algorithm</span><strong>{trustAnchorStatus?.signature_algorithm || "Not available"}</strong></div>
                <div className="panel trust-data-card"><span>DPAPI access</span><strong>{trustAnchorStatus?.dpapi_access || "Not checked"}</strong></div>
                <div className="panel trust-data-card"><span>Private key file</span><strong>{trustAnchorStatus ? (trustAnchorStatus.private_key_present ? "Present (protected)" : "Missing") : "Not checked"}</strong></div>
                <div className="panel trust-data-card"><span>Public key file</span><strong>{trustAnchorStatus ? (trustAnchorStatus.public_key_present ? "Present" : "Missing") : "Not checked"}</strong></div>
                <div className="panel trust-data-card"><span>Key identity match</span><strong>{trustAnchorStatus?.identity_match || "Not checked"}</strong></div>
                <div className="panel trust-data-card"><span>Private-key handling</span><strong>Never displayed</strong></div>
                <div className="panel trust-data-card trust-data-wide"><span>Public-key SHA-256 fingerprint</span><strong className="blockchain-mono">{trustAnchorStatus?.public_key_sha256 || "Not available"}</strong></div>
              </div>

              {trustAnchorStatus?.status === "ERROR" && (
                <div className="blockchain-note">
                  The status check failed. Review the backend account and DPAPI access. Do not create a replacement signing identity until the existing key has been investigated and safely backed up.
                </div>
              )}

              <div className="panel trust-checkpoint-panel">
                <div className="trust-section-heading">
                  <div>
                    <h3>Signed audit checkpoints</h3>
                    <p>Checkpoint history is metadata only. A checkpoint remains unverified until its signature is checked.</p>
                  </div>
                  <button className="primary-button" onClick={handleCreateTrustCheckpoint} disabled={!selectedCase || trustActionBusy}>
                    {trustActionBusy ? "Working..." : "Create signed checkpoint"}
                  </button>
                </div>

                <div className="blockchain-field">
                  <label htmlFor="trust-case-select">Investigation</label>
                  <select
                    id="trust-case-select"
                    value={selectedCase?.case_number || ""}
                    onChange={(event) => {
                      const chosen = cases.find((item) => item.case_number === event.target.value) || null;
                      setSelectedCase(chosen);
                      setTrustVerifyResult(null);
                      setTrustAnchorError("");
                      loadTrustCheckpoints(chosen?.case_number);
                    }}
                  >
                    <option value="">Select an investigation</option>
                    {cases.map((item) => (
                      <option key={item.case_number} value={item.case_number}>
                        {item.case_number} — {item.case_name || "Untitled investigation"}
                      </option>
                    ))}
                  </select>
                </div>

                {selectedCase && (
                  <>
                    <div className="trust-section-heading trust-history-heading">
                      <div><h3>Checkpoint history</h3><p>{trustCheckpointLoading ? "Loading checkpoint history..." : `${trustCheckpoints.length} checkpoint(s) found`}</p></div>
                      <button className="secondary-button" onClick={() => loadTrustCheckpoints(selectedCase.case_number)} disabled={trustCheckpointLoading}>
                        Refresh history
                      </button>
                    </div>
                    {trustCheckpoints.length === 0 && !trustCheckpointLoading ? (
                      <div className="trust-empty">No signed checkpoints were returned for this investigation.</div>
                    ) : (
                      <div className="trust-history-list">
                        {trustCheckpoints.map((item) => (
                          <button
                            type="button"
                            key={item.checkpoint_id}
                            className={`trust-history-item ${trustCheckpointId === item.checkpoint_id ? "selected" : ""}`}
                            onClick={() => { setTrustCheckpointId(item.checkpoint_id); setTrustVerifyResult(null); }}
                          >
                            <span><strong>{item.checkpoint_id}</strong><small>{formatDate(item.created_at)} · {item.event_count ?? "?"} events</small></span>
                            <span className="trust-unverified">{item.verification_status || "NOT_VERIFIED"}</span>
                          </button>
                        ))}
                      </div>
                    )}
                    <div className="blockchain-field">
                      <label htmlFor="trust-checkpoint-select">Checkpoint to verify</label>
                      <select id="trust-checkpoint-select" value={trustCheckpointId} onChange={(event) => { setTrustCheckpointId(event.target.value); setTrustVerifyResult(null); }}>
                        <option value="">Select a checkpoint</option>
                        {trustCheckpoints.map((item) => <option key={item.checkpoint_id} value={item.checkpoint_id}>{item.checkpoint_id}</option>)}
                      </select>
                    </div>
                    <div className="blockchain-actions">
                      <button className="primary-button" onClick={handleVerifyTrustCheckpoint} disabled={!trustCheckpointId || trustActionBusy}>
                        {trustActionBusy ? "Verifying..." : "Verify Ed25519 signature"}
                      </button>
                    </div>
                  </>
                )}
                {!selectedCase && <p className="blockchain-help">Select an investigation to view or create its signed checkpoints.</p>}
              </div>

              {trustVerifyResult && (
                <div className="panel blockchain-result-panel">
                  <div className="blockchain-result-heading">
                    <h3>Signature verification result</h3>
                    <span className={`blockchain-status ${trustVerifyResult.status === "VALID" ? "is-valid" : ""}`}>{trustVerifyResult.status || "UNKNOWN"}</span>
                  </div>
                  <div className="blockchain-data-grid">
                    <div><span>Checkpoint</span><strong className="blockchain-mono">{trustVerifyResult.checkpoint_id || trustCheckpointId}</strong></div>
                    <div><span>Signature valid</span><strong>{trustVerifyResult.signature_valid === true ? "Yes" : trustVerifyResult.signature_valid === false ? "No" : "Not reported"}</strong></div>
                    <div><span>Checkpoint events</span><strong>{trustVerifyResult.checkpoint_event_count ?? "Not reported"}</strong></div>
                    <div><span>Current events</span><strong>{trustVerifyResult.current_event_count ?? "Not reported"}</strong></div>
                  </div>
                  {trustVerifyResult.status === "VALID" && <div className="blockchain-success-note">The signature is valid and the signed checkpoint state matches the current case state.</div>}
                  {trustVerifyResult.status && trustVerifyResult.status !== "VALID" && <div className="blockchain-note">Review this verification result and any differences before relying on the checkpoint.</div>}
                  {trustVerifyResult.differences && Object.keys(trustVerifyResult.differences).length > 0 && (
                    <pre className="trust-differences">{JSON.stringify(trustVerifyResult.differences, null, 2)}</pre>
                  )}
                  {trustVerifyResult.message && <p className="blockchain-help">{trustVerifyResult.message}</p>}
                </div>
              )}

              <div className="panel trust-recovery-note">
                <h3>Key protection and recovery</h3>
                <p>The signing private key is protected using Windows DPAPI CurrentUser. It is not displayed by this page. Losing access to the Windows account or its protected key material may prevent verification or signing operations. Keep an approved, access-controlled recovery plan and never copy private-key secrets into the dashboard, source code or logs.</p>
              </div>
            </div>
          )}

          {activePage === "Audit Trail" && (
            <div className="module-page">
              <div className="module-toolbar"><div><h2>Audit trail</h2><p>{selectedCase ? `Case: ${selectedCase.case_number}` : "Investigation activity records."}</p></div></div>
              {selectedCase ? (
                <div className="panel module-info-panel"><h3>Audit records are stored on the backend</h3><p>The current backend writes hash-linked events to the case's <code>Audit_Trail/audit.jsonl</code> file.</p><div className="module-note">A read-only API endpoint to retrieve audit events has not been included in the API contract supplied for this frontend. The UI will not read local server files directly.</div></div>
              ) : (
                <div className="panel empty-state"><h3>Select an investigation first</h3><button className="secondary-button" onClick={() => setActivePage("Cases")}>Go to cases</button></div>
              )}
            </div>
          )}

          {["Timeline"].includes(activePage) && (
            <div className="panel placeholder-panel">
              <div className="empty-icon">{"◷"}</div>
              <h2>{activePage}</h2>
              <p>{"A unified event timeline requires timestamped evidence and examination events from the backend."}</p>
              <span className="module-coming-soon">Backend integration pending</span>
            </div>
          )}

          <footer>
            <span>NoExiF Digital Forensics Platform</span>
            <span>Built for evidence integrity and investigation intelligence</span>
          </footer>
        </section>
      </main>
    </div>
  );
}

export default App;
