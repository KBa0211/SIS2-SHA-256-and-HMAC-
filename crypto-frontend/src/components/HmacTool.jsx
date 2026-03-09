import { useState } from "react";

function HmacTool() {
  const [message, setMessage] = useState("");
  const [key, setKey] = useState("");
  const [result, setResult] = useState("");

  const generateHmac = async () => {
    const res = await fetch("/api/hmac", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, key })
    });

    const data = await res.json();
    setResult(data.hmac);
  };

  return (
    <div>
      <h2>HMAC Generator</h2>

      <input
        placeholder="Message"
        value={message}
        onChange={(e) => setMessage(e.target.value)}
      />

      <input
        placeholder="Secret Key"
        value={key}
        onChange={(e) => setKey(e.target.value)}
      />

      <button onClick={generateHmac}>Generate</button>

      {result && <p className="result">{result}</p>}
    </div>
  );
}

export default HmacTool;