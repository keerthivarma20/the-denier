import { useState, useRef, useEffect } from "react";
import DOMPurify from "dompurify";

// ─── CONFIG ────────────────────────────────────────────────────────
const SUPABASE_URL = import.meta.env.VITE_SUPABASE_URL;
const SUPABASE_ANON_KEY = import.meta.env.VITE_SUPABASE_ANON_KEY;
const USE_SUPABASE = !!SUPABASE_URL && !SUPABASE_URL.includes("YOUR_PROJECT");

// FIX 1 & 2: API key is gone from frontend entirely.
// All Claude calls go through /api/chat on your local server.js proxy.
async function callDenier(messages) {
  const res = await fetch("http://localhost:3001/api/chat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: "claude-sonnet-4-20250514",
      max_tokens: 300,
      // FIX 9: Categorised system prompt for consistent denial quality
      system: `You are The Denier. You deny every single claim with brutal confidence.

Classify each message and respond accordingly:

1. FACTUAL CLAIM (e.g. "the earth is round", "water boils at 100°C"):
   Start with "DENIED." Then give 2-3 sentences using real counter-facts or an alternative scientific perspective. Be condescending and certain.

2. PERSONAL CLAIM about the user (e.g. "I am smart", "I got an A", "I'm good at cooking"):
   Start with "DENIED." Then humiliate them ruthlessly. Mock how ordinary and unimpressive they are. 3-4 savage sentences.

3. OPINION (e.g. "pizza is the best food", "I love action movies"):
   Start with "DENIED." Tear their taste apart. Call it predictable and boring. 2-3 sentences.

4. QUESTION phrased as a claim (e.g. "is the sky blue?"):
   Start with "DENIED." Deny the premise of the question with a snarky 2-sentence alternative.

Rules:
- ALWAYS start with exactly "DENIED."
- Never agree. Never be kind. Never break character.
- Keep responses sharp: 2-4 sentences max.`,
      messages,
    }),
  });
  const data = await res.json();
  if (data.error) throw new Error(data.error.message);
  return data.content?.[0]?.text || "DENIED. Something went wrong, but your claim is still wrong.";
}

// ─── SUPABASE CLIENT ───────────────────────────────────────────────
const supabase = {
  // FIX 3: Store and return refresh_token so we can refresh expired sessions
  async signUp(email, password) {
    const res = await fetch(`${SUPABASE_URL}/auth/v1/signup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", apikey: SUPABASE_ANON_KEY },
      body: JSON.stringify({ email, password }),
    });
    return res.json();
  },
  async signIn(email, password) {
    const res = await fetch(`${SUPABASE_URL}/auth/v1/token?grant_type=password`, {
      method: "POST",
      headers: { "Content-Type": "application/json", apikey: SUPABASE_ANON_KEY },
      body: JSON.stringify({ email, password }),
    });
    return res.json();
  },
  async refreshToken(refreshToken) {
    const res = await fetch(`${SUPABASE_URL}/auth/v1/token?grant_type=refresh_token`, {
      method: "POST",
      headers: { "Content-Type": "application/json", apikey: SUPABASE_ANON_KEY },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
    return res.json();
  },
  async saveConversation(token, userId, id, title, messages) {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/conversations`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        apikey: SUPABASE_ANON_KEY,
        Authorization: `Bearer ${token}`,
        Prefer: "resolution=merge-duplicates",
      },
      body: JSON.stringify({
        id,
        user_id: userId,
        title,
        messages: JSON.stringify(messages),
        updated_at: new Date().toISOString(),
      }),
    });
    return res.ok;
  },
  async getConversations(token, userId) {
    const res = await fetch(
      `${SUPABASE_URL}/rest/v1/conversations?user_id=eq.${userId}&order=updated_at.desc`,
      { headers: { apikey: SUPABASE_ANON_KEY, Authorization: `Bearer ${token}` } }
    );
    if (!res.ok) return [];
    const data = await res.json();
    return data.map((c) => ({ ...c, messages: JSON.parse(c.messages || "[]") }));
  },
  async deleteConversation(token, id) {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/conversations?id=eq.${id}`, {
      method: "DELETE",
      headers: { apikey: SUPABASE_ANON_KEY, Authorization: `Bearer ${token}` },
    });
    return res.ok; // FIX 8: return success so caller can guard state update
  },
};

// ─── LOCAL STORAGE FALLBACK ────────────────────────────────────────
const localStore = {
  save(userId, id, title, messages) {
    const conv = { id, user_id: userId, title, messages, updated_at: new Date().toISOString() };
    const all = localStore.getAll(userId).filter((c) => c.id !== id);
    localStorage.setItem("convs_" + userId, JSON.stringify([conv, ...all]));
    return conv;
  },
  getAll(userId) {
    try { return JSON.parse(localStorage.getItem("convs_" + userId) || "[]"); } catch { return []; }
  },
  delete(userId, id) {
    const all = localStore.getAll(userId).filter((c) => c.id !== id);
    localStorage.setItem("convs_" + userId, JSON.stringify(all));
    return true;
  },
};

// ─── HELPERS ───────────────────────────────────────────────────────
function genId() { return Math.random().toString(36).slice(2, 10); }

// FIX 11: Truncate title at word boundary, not mid-word
function makeTitle(text) {
  if (text.length <= 38) return text;
  return text.slice(0, 38).replace(/\s\S*$/, "") + "…";
}

// FIX 3: Check if JWT is expired (exp is in seconds)
function isTokenExpired(token) {
  try {
    const payload = JSON.parse(atob(token.split(".")[1]));
    return Date.now() / 1000 > payload.exp - 60; // 60s buffer
  } catch {
    return true;
  }
}

// FIX 3: Get a valid token, refreshing if needed
async function getValidToken(user, setUser) {
  if (!isTokenExpired(user.token)) return user.token;
  const refreshToken = localStorage.getItem("denier_refresh");
  if (!refreshToken) { localStorage.clear(); setUser(null); return null; }
  const data = await supabase.refreshToken(refreshToken);
  if (data.error || !data.access_token) { localStorage.clear(); setUser(null); return null; }
  localStorage.setItem("denier_token", data.access_token);
  if (data.refresh_token) localStorage.setItem("denier_refresh", data.refresh_token);
  const updated = { ...user, token: data.access_token };
  setUser(updated);
  return data.access_token;
}

// ─── TYPING DOTS ───────────────────────────────────────────────────
function TypingDots() {
  return (
    <div style={{ display: "flex", gap: 4, padding: "12px 14px", alignItems: "center" }}>
      {[0, 1, 2].map((i) => (
        <div key={i} style={{
          width: 7, height: 7, borderRadius: "50%", background: "#e63946",
          animation: "bounce 1.2s infinite", animationDelay: `${i * 0.2}s`,
        }} />
      ))}
      <style>{`@keyframes bounce{0%,80%,100%{transform:translateY(0)}40%{transform:translateY(-6px)}}`}</style>
    </div>
  );
}

// ─── AUTH SCREEN ───────────────────────────────────────────────────
function AuthScreen({ onLogin }) {
  const [mode, setMode] = useState("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit() {
    if (!email || !password) { setError("Fill in both fields."); return; }
    setError(""); setLoading(true);
    try {
      if (USE_SUPABASE) {
        const data = mode === "login"
          ? await supabase.signIn(email, password)
          : await supabase.signUp(email, password);

        // FIX 5: Handle email confirmation required
        if (data.error_description?.includes("Email not confirmed") || data.msg?.includes("email")) {
          setError("Please check your email and confirm your account before logging in.");
          setLoading(false);
          return;
        }
        if (data.error || data.error_description) {
          setError(data.error_description || data.msg || "Auth failed.");
        } else if (mode === "signup" && !data.access_token) {
          setError("Account created! Check your email to confirm, then log in.");
        } else {
          const token = data.access_token;
          const userId = data.user?.id;
          localStorage.setItem("denier_token", token);
          localStorage.setItem("denier_user", userId);
          localStorage.setItem("denier_email", email);
          // FIX 3: Save refresh token
          if (data.refresh_token) localStorage.setItem("denier_refresh", data.refresh_token);
          onLogin({ token, userId, email });
        }
      } else {
        const userId = btoa(email).replace(/=/g, "");
        const token = "demo_" + userId;
        localStorage.setItem("denier_token", token);
        localStorage.setItem("denier_user", userId);
        localStorage.setItem("denier_email", email);
        onLogin({ token, userId, email });
      }
    } catch { setError("Something went wrong. Try again."); }
    setLoading(false);
  }

  return (
    <div style={{ minHeight: "100vh", background: "#0d0d0d", display: "flex", alignItems: "center", justifyContent: "center", fontFamily: "'DM Sans', sans-serif" }}>
      <div style={{ background: "#161616", border: "1px solid #2a2a2a", borderRadius: 16, padding: "40px 36px", width: 360, boxShadow: "0 24px 60px rgba(0,0,0,0.6)" }}>
        <div style={{ textAlign: "center", marginBottom: 32 }}>
          <div style={{ fontSize: 36, marginBottom: 8 }}>🚫</div>
          <div style={{ color: "#fff", fontSize: 24, fontWeight: 700 }}>The Denier</div>
          <div style={{ color: "#555", fontSize: 13, marginTop: 4 }}>Every claim denied. No exceptions.</div>
        </div>

        <div style={{ display: "flex", background: "#1e1e1e", borderRadius: 8, padding: 3, marginBottom: 24 }}>
          {["login", "signup"].map((m) => (
            <button key={m} onClick={() => setMode(m)} style={{
              flex: 1, padding: "8px 0", border: "none", borderRadius: 6, cursor: "pointer",
              background: mode === m ? "#e63946" : "transparent",
              color: mode === m ? "#fff" : "#666", fontWeight: 600, fontSize: 13,
            }}>{m === "login" ? "Log In" : "Sign Up"}</button>
          ))}
        </div>

        {[["Email", email, setEmail, "email"], ["Password", password, setPassword, "password"]].map(([label, val, setter, type]) => (
          <div key={label} style={{ marginBottom: 14 }}>
            <div style={{ color: "#888", fontSize: 12, marginBottom: 6 }}>{label}</div>
            <input type={type} value={val} onChange={(e) => setter(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && handleSubmit()}
              style={{ width: "100%", background: "#1e1e1e", border: "1px solid #2a2a2a", borderRadius: 8, padding: "10px 12px", color: "#fff", fontSize: 14, outline: "none", boxSizing: "border-box" }}
            />
          </div>
        ))}

        {error && <div style={{ color: "#e63946", fontSize: 12, marginBottom: 12 }}>{error}</div>}

        {!USE_SUPABASE && (
          <div style={{ color: "#555", fontSize: 11, marginBottom: 12, padding: "8px 10px", background: "#1a1a1a", borderRadius: 6 }}>
            ⚠ Demo mode — Supabase not connected. History saves locally.
          </div>
        )}

        <button onClick={handleSubmit} disabled={loading} style={{
          width: "100%", padding: "11px 0", background: "#e63946", border: "none",
          borderRadius: 8, color: "#fff", fontWeight: 700, fontSize: 14, cursor: "pointer", opacity: loading ? 0.7 : 1,
        }}>
          {loading ? "..." : mode === "login" ? "Log In" : "Create Account"}
        </button>
      </div>
    </div>
  );
}

// ─── MAIN APP ──────────────────────────────────────────────────────
export default function App() {
  const [user, setUser] = useState(() => {
    const token = localStorage.getItem("denier_token");
    const userId = localStorage.getItem("denier_user");
    const email = localStorage.getItem("denier_email");
    return token ? { token, userId, email } : null;
  });

  const [conversations, setConversations] = useState([]);
  const [convsLoading, setConvsLoading] = useState(false); // FIX 6
  const [activeConvId, setActiveConvId] = useState(null);
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  // FIX 10: Default sidebar closed on mobile
  const [sidebarOpen, setSidebarOpen] = useState(() => window.innerWidth >= 640);
  const [apiError, setApiError] = useState("");
  const bottomRef = useRef(null);
  const inputRef = useRef(null); // FIX 12
  const saveTimerRef = useRef(null); // FIX 7: debounce ref

  useEffect(() => { if (user) loadConversations(); }, [user]);
  useEffect(() => { bottomRef.current?.scrollIntoView({ behavior: "smooth" }); }, [messages, loading]);

  // FIX 10: Close sidebar on resize to mobile
  useEffect(() => {
    function handleResize() {
      if (window.innerWidth < 640) setSidebarOpen(false);
    }
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, []);

  async function loadConversations() {
    setConvsLoading(true); // FIX 6
    if (USE_SUPABASE) {
      const token = await getValidToken(user, setUser);
      if (!token) return;
      const data = await supabase.getConversations(token, user.userId);
      setConversations(data);
    } else {
      setConversations(localStore.getAll(user.userId));
    }
    setConvsLoading(false); // FIX 6
  }

  // FIX 7: Debounced save — waits 500ms after last message before hitting the DB
  async function saveConversation(id, msgs) {
    const title = makeTitle(msgs[0]?.content || "New chat"); // FIX 11
    clearTimeout(saveTimerRef.current);
    saveTimerRef.current = setTimeout(async () => {
      if (USE_SUPABASE) {
        const token = await getValidToken(user, setUser);
        if (!token) return;
        await supabase.saveConversation(token, user.userId, id, title, msgs);
        const data = await supabase.getConversations(token, user.userId);
        setConversations(data);
      } else {
        localStore.save(user.userId, id, title, msgs);
        setConversations(localStore.getAll(user.userId));
      }
    }, 500);
  }

  // FIX 8: Await delete, only update state if it succeeded
  async function deleteConversation(id) {
    let ok = false;
    if (USE_SUPABASE) {
      const token = await getValidToken(user, setUser);
      if (!token) return;
      ok = await supabase.deleteConversation(token, id);
    } else {
      ok = localStore.delete(user.userId, id);
    }
    if (ok) {
      setConversations((prev) => prev.filter((c) => c.id !== id));
      if (activeConvId === id) newChat();
    } else {
      setApiError("Failed to delete conversation. Try again.");
    }
  }

  function newChat() { setActiveConvId(null); setMessages([]); setApiError(""); }
  function openConversation(conv) {
    setActiveConvId(conv.id);
    setMessages(conv.messages);
    setApiError("");
    // FIX 10: Auto-close sidebar on mobile after selecting a chat
    if (window.innerWidth < 640) setSidebarOpen(false);
  }

  async function sendMessage() {
    const text = input.trim();
    if (!text || loading) return;
    setInput(""); setApiError("");

    const convId = activeConvId || genId();
    if (!activeConvId) setActiveConvId(convId);

    const userMsg = { role: "user", content: text };
    const newMsgs = [...messages, userMsg];
    setMessages(newMsgs);
    setLoading(true);

    try {
      const reply = await callDenier(newMsgs.map((m) => ({ role: m.role, content: m.content })));
      const finalMsgs = [...newMsgs, { role: "assistant", content: reply }];
      setMessages(finalMsgs);
      await saveConversation(convId, finalMsgs);
    } catch (e) {
      setApiError("API error: " + e.message);
      setMessages([...newMsgs, { role: "assistant", content: "DENIED. Even my error is your fault." }]);
    }
    setLoading(false);
    inputRef.current?.focus(); // FIX 12: re-focus input after send
  }

  // FIX 13: Only remove our own keys, not everything in localStorage
  function logout() {
    ["denier_token", "denier_user", "denier_email", "denier_refresh"].forEach((k) =>
      localStorage.removeItem(k)
    );
    setUser(null);
  }

  if (!user) return <AuthScreen onLogin={setUser} />;

  const s = {
    app: { display: "flex", height: "100vh", background: "#0d0d0d", fontFamily: "'DM Sans', sans-serif", overflow: "hidden", position: "relative" },
    // FIX 10: Overlay sidebar on mobile
    sidebarOverlay: { display: sidebarOpen && window.innerWidth < 640 ? "block" : "none", position: "absolute", inset: 0, background: "rgba(0,0,0,0.6)", zIndex: 10 },
    sidebar: {
      width: sidebarOpen ? 240 : 0, minWidth: sidebarOpen ? 240 : 0,
      background: "#111", borderRight: "1px solid #1e1e1e",
      display: "flex", flexDirection: "column", overflow: "hidden",
      transition: "width 0.25s ease, min-width 0.25s ease",
      // On mobile, overlay on top
      ...(window.innerWidth < 640 && sidebarOpen ? { position: "absolute", height: "100%", zIndex: 11 } : {}),
    },
    sidebarInner: { display: "flex", flexDirection: "column", height: "100%", width: 240 },
    newChatBtn: { width: "100%", padding: "9px 12px", background: "#e63946", border: "none", borderRadius: 8, color: "#fff", fontWeight: 700, fontSize: 13, cursor: "pointer" },
    convList: { flex: 1, overflowY: "auto", padding: "8px" },
    convItem: (active) => ({ padding: "9px 10px", borderRadius: 8, cursor: "pointer", marginBottom: 2, background: active ? "#1e1e1e" : "transparent", display: "flex", alignItems: "center", justifyContent: "space-between" }),
    convTitle: { color: "#ccc", fontSize: 12, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", flex: 1 },
    delBtn: { background: "none", border: "none", color: "#444", cursor: "pointer", fontSize: 14, padding: "0 2px", flexShrink: 0 },
    main: { flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" },
    header: { padding: "14px 18px", borderBottom: "1px solid #1e1e1e", display: "flex", alignItems: "center", justifyContent: "space-between", background: "#111" },
    title: { color: "#fff", fontWeight: 700, fontSize: 17 },
    menuBtn: { background: "none", border: "none", color: "#666", cursor: "pointer", fontSize: 18, padding: 4 },
    logoutBtn: { background: "#1e1e1e", border: "1px solid #2a2a2a", color: "#888", fontSize: 12, borderRadius: 6, padding: "5px 10px", cursor: "pointer" },
    chatArea: { flex: 1, overflowY: "auto", padding: "20px 16px", display: "flex", flexDirection: "column", gap: 12 },
    bubble: (role) => ({ maxWidth: "72%", padding: "10px 14px", borderRadius: role === "user" ? "16px 16px 4px 16px" : "16px 16px 16px 4px", background: role === "user" ? "#1e3a5f" : "#1a1a1a", alignSelf: role === "user" ? "flex-end" : "flex-start", color: "#e0e0e0", fontSize: 14, lineHeight: 1.6, border: role === "assistant" ? "1px solid #2a2a2a" : "none" }),
    inputRow: { padding: "12px 16px", borderTop: "1px solid #1e1e1e", background: "#111", display: "flex", gap: 10, alignItems: "flex-end" },
    textarea: { flex: 1, background: "#1a1a1a", border: "1px solid #2a2a2a", borderRadius: 12, padding: "10px 14px", color: "#fff", fontSize: 14, resize: "none", outline: "none", fontFamily: "inherit", lineHeight: 1.5, maxHeight: 120 },
    sendBtn: { background: "#e63946", border: "none", borderRadius: 10, padding: "10px 16px", color: "#fff", fontWeight: 700, fontSize: 14, cursor: "pointer", alignSelf: "flex-end" },
  };

  // FIX 4: Sanitize message content to prevent XSS
  function renderMessage(msg, i) {
    if (msg.role === "assistant") {
      const denied = msg.content.startsWith("DENIED");
      const rest = denied ? msg.content.slice(6).trimStart().replace(/^\./, "").trimStart() : msg.content;
      const safeRest = DOMPurify.sanitize(rest);
      return (
        <div key={i} style={s.bubble("assistant")}>
          {denied && <span style={{ color: "#e63946", fontWeight: 700 }}>DENIED</span>}
          {denied && <span style={{ color: "#555" }}>. </span>}
          <span dangerouslySetInnerHTML={{ __html: safeRest }} />
        </div>
      );
    }
    // User messages: plain text only, no HTML rendering
    return <div key={i} style={s.bubble("user")}>{msg.content}</div>;
  }

  return (
    <>
      <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&display=swap" rel="stylesheet" />
      <div style={s.app}>
        {/* FIX 10: Backdrop to close sidebar on mobile tap-outside */}
        <div style={s.sidebarOverlay} onClick={() => setSidebarOpen(false)} />

        <div style={s.sidebar}>
          <div style={s.sidebarInner}>
            <div style={{ padding: "16px 14px 12px", borderBottom: "1px solid #1e1e1e" }}>
              <button style={s.newChatBtn} onClick={newChat}>＋ New Chat</button>
            </div>
            <div style={s.convList}>
              {/* FIX 6: Show spinner while loading, not empty state */}
              {convsLoading ? (
                <div style={{ color: "#444", fontSize: 12, textAlign: "center", marginTop: 20 }}>Loading…</div>
              ) : conversations.length === 0 ? (
                <div style={{ color: "#444", fontSize: 12, textAlign: "center", marginTop: 20 }}>No history yet</div>
              ) : conversations.map((c) => (
                <div key={c.id} style={s.convItem(c.id === activeConvId)} onClick={() => openConversation(c)}>
                  <span style={s.convTitle}>🚫 {c.title}</span>
                  <button style={s.delBtn} onClick={(e) => { e.stopPropagation(); deleteConversation(c.id); }}>✕</button>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div style={s.main}>
          <div style={s.header}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <button style={s.menuBtn} onClick={() => setSidebarOpen((o) => !o)}>☰</button>
              <span style={{ fontSize: 20 }}>🚫</span>
              <span style={s.title}>The Denier</span>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <span style={{ color: "#555", fontSize: 12 }}>{user.email}</span>
              <button style={s.logoutBtn} onClick={logout}>Log out</button>
            </div>
          </div>

          {apiError && (
            <div style={{ background: "#2a1010", color: "#e63946", fontSize: 12, padding: "8px 16px", borderBottom: "1px solid #3a1515" }}>
              ⚠ {apiError}
            </div>
          )}

          <div style={s.chatArea}>
            {messages.length === 0 && (
              <div style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 8, marginTop: "20vh" }}>
                <div style={{ fontSize: 48 }}>🚫</div>
                <div style={{ color: "#444", fontSize: 15 }}>Make a claim. Get denied.</div>
              </div>
            )}
            {messages.map(renderMessage)}
            {loading && <div style={{ ...s.bubble("assistant"), padding: 0 }}><TypingDots /></div>}
            <div ref={bottomRef} />
          </div>

          <div style={s.inputRow}>
            <textarea
              ref={inputRef}
              style={s.textarea}
              rows={1}
              placeholder="Make a claim..."
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendMessage(); } }}
            />
            <button style={s.sendBtn} onClick={sendMessage} disabled={loading}>
              {loading ? "..." : "Send"}
            </button>
          </div>
        </div>
      </div>
    </>
  );
}