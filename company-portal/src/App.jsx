import { useEffect, useRef, useState } from "react";
import "./App.css";

const suggestions = [
  "Help me plan an authorised Windows investigation",
  "What evidence can indicate unauthorised logins?",
  "How can I investigate possible USB file transfers?",
];

export default function App() {
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState([]);
  const [sending, setSending] = useState(false);
  const [serviceStatus, setServiceStatus] = useState("checking");
  const [error, setError] = useState("");
  const endRef = useRef(null);

  useEffect(() => {
    let active = true;
    fetch("/api/chat/health")
      .then((response) => response.json())
      .then((data) => {
        if (active) setServiceStatus(data.status === "connected" ? "connected" : "disconnected");
      })
      .catch(() => active && setServiceStatus("disconnected"));
    return () => { active = false; };
  }, []);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, sending]);

  async function submit(event) {
    event.preventDefault();
    const content = input.trim();
    if (!content || sending) return;

    const updated = [...messages, { role: "user", content }];
    setMessages(updated);
    setInput("");
    setError("");
    setSending(true);

    try {
      const response = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ messages: updated.map(({ role, content: text }) => ({ role, content: text })) }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "The AI service could not answer.");
      setMessages((current) => [...current, { role: "assistant", content: data.reply }]);
      setServiceStatus("connected");
    } catch (err) {
      setError(err.message || "Unable to contact the NoExiF backend.");
      setServiceStatus("disconnected");
    } finally {
      setSending(false);
    }
  }

  const statusText = {
    checking: "Checking local AI",
    connected: "Local AI connected",
    disconnected: "Local AI unavailable",
  }[serviceStatus];

  return (
    <div className="portal-shell">
      <header className="topbar">
        <a className="brand" href="#home" aria-label="NoExiF home">
          <img className="brand-symbol" src="/noexif-logo.webp" alt="" />
          <span className="brand-name">NoExiF</span>
        </a>
        <div className={`service-status ${serviceStatus}`}>
          <span className="status-indicator" />
          {statusText}
        </div>
      </header>

      <main className="main-content" id="home">
        <section className="intro">
          <p className="eyebrow">DIGITAL FORENSIC INVESTIGATION</p>
          <h1>How can I help with your investigation?</h1>
          <p className="intro-copy">
            Describe the issue in plain language. NoExiF can help you understand evidence
            and plan an authorised investigation.
          </p>
        </section>

        <div className="preview-notice" role="status">
          <strong>Early access</strong>
          <span>The local AI can discuss and plan investigations. Device agents and forensic tools are not connected yet.</span>
        </div>

        <section className="chat-area" aria-label="Conversation">
          {messages.length === 0 ? (
            <div className="empty-state">
              <img className="assistant-mark" src="/noexif-logo.webp" alt="" />
              <div>
                <h2>Start a conversation</h2>
                <p>Ask a question or choose a suggested request below.</p>
              </div>
            </div>
          ) : (
            <div className="message-list" aria-live="polite">
              {messages.map((message, index) => (
                <article className={`message ${message.role}`} key={index}>
                  <span className="message-label">{message.role === "user" ? "YOU" : "NOEXIF AI"}</span>
                  <p>{message.content}</p>
                </article>
              ))}
              {sending && <article className="message assistant"><span className="message-label">NOEXIF AI</span><p>Thinking…</p></article>}
              <div ref={endRef} />
            </div>
          )}
        </section>

        <section className="composer-section">
          {messages.length === 0 && (
            <div className="suggestions" aria-label="Suggested requests">
              {suggestions.map((suggestion) => (
                <button type="button" key={suggestion} onClick={() => setInput(suggestion)}>{suggestion}</button>
              ))}
            </div>
          )}
          {error && <p className="chat-error" role="alert">{error}</p>}
          <form className="composer" onSubmit={submit}>
            <textarea
              value={input}
              onChange={(event) => setInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.shiftKey) {
                  event.preventDefault();
                  event.currentTarget.form?.requestSubmit();
                }
              }}
              placeholder="Describe your investigation..."
              rows={2}
              aria-label="Describe your investigation"
            />
            <button type="submit" disabled={!input.trim() || sending}>{sending ? "Sending…" : "Send"}</button>
          </form>
          <p className="privacy-note">
            Only submit information for investigations you are authorised to conduct. Do not enter passwords or private keys.
            NoExiF has not inspected any device unless a connected forensic tool explicitly reports that it has.
          </p>
        </section>
      </main>
      <footer className="footer">NoExiF · Company investigation portal</footer>
    </div>
  );
}
