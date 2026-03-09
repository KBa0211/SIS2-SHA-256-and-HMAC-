import { useState } from "react";

function HashTool() {
  const [text, setText] = useState("");
  const [algorithm, setAlgorithm] = useState("sha256");
  const [hash, setHash] = useState("");

  const generateHash = async () => {
    const res = await fetch("/api/hash", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, algorithm })
    });

    const data = await res.json();
    setHash(data.hash);
  };

  return (
    <div>
      <h2>Hash Generator</h2>

      <input
        placeholder="Text"
        value={text}
        onChange={(e) => setText(e.target.value)}
      />

      <input
        placeholder="Algorithm (sha256, md5...)"
        value={algorithm}
        onChange={(e) => setAlgorithm(e.target.value)}
      />

      <button onClick={generateHash}>Generate</button>

      {hash && <p className="result">{hash}</p>}
    </div>
  );
}

export default HashTool;