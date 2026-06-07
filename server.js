import express from "express";
import cors from "cors";
import { readFileSync } from "fs";
import { resolve } from "path";

// Load .env manually
try {
  const envPath = resolve(process.cwd(), ".env");
  const envFile = readFileSync(envPath, "utf8");
  for (const line of envFile.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eqIndex = trimmed.indexOf("=");
    if (eqIndex === -1) continue;
    const key = trimmed.slice(0, eqIndex).trim();
    const value = trimmed.slice(eqIndex + 1).trim().replace(/^["']|["']$/g, "");
    if (!process.env[key]) process.env[key] = value;
  }
  console.log("✓ .env loaded");
} catch {
  console.warn("⚠ No .env file found — make sure GROQ_API_KEY is set");
}

const app = express();
app.use(cors({ origin: "http://localhost:5173" }));
app.use(express.json());

app.post("/api/chat", async (req, res) => {
  const key = process.env.GROQ_API_KEY;

  if (!key || key === "your-key-here") {
    console.error("✗ GROQ_API_KEY is missing or not set in .env");
    return res.status(500).json({
      error: { message: "Server misconfiguration: API key not set. Check your .env file." },
    });
  }

  try {
    const response = await fetch("https://api.groq.com/openai/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${key}`,
      },
      body: JSON.stringify({
        model: "llama-3.3-70b-versatile",
        max_tokens: 300,
        messages: [
          { role: "system", content: req.body.system },
          ...req.body.messages,
        ],
      }),
    });

    const data = await response.json();

    if (data.error) {
      console.error("Groq API error:", data.error);
      return res.status(500).json({ error: { message: data.error.message } });
    }

    // Convert Groq's OpenAI-style response to the shape App.jsx expects
    res.json({
      content: [{ text: data.choices?.[0]?.message?.content || "DENIED. Even the AI gave up on you." }],
    });
  } catch (err) {
    console.error("Server error:", err.message);
    res.status(500).json({ error: { message: err.message } });
  }
});

app.listen(3001, () => {
  console.log("✓ Proxy running on http://localhost:3001");
  console.log("  GROQ_API_KEY:", process.env.GROQ_API_KEY ? "loaded ✓" : "MISSING ✗");
});
