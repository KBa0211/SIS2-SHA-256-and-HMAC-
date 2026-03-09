import { useState } from "react";

function VerifyPassword() {
  const [password, setPassword] = useState("");
  const [result, setResult] = useState("");

  const verifyPassword = async () => {
    const res = await fetch("/api/password/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password })
    });

    const data = await res.json();
    setResult(data.message);
  };

  return (
    <div>
      <h2>Verify Password</h2>

      <input
        type="password"
        placeholder="Password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />

      <button onClick={verifyPassword}>Verify</button>

      {result && <p className="result">{result}</p>}
    </div>
  );
}

export default VerifyPassword;