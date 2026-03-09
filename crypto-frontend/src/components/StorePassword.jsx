import { useState } from "react";

function StorePassword() {
  const [password, setPassword] = useState("");
  const [result, setResult] = useState("");

  const storePassword = async () => {
    const res = await fetch("/api/password/store", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password })
    });

    const data = await res.json();
    setResult(data.message);
  };

  return (
    <div>
      <h2>Store Password</h2>

      <input
        type="password"
        placeholder="Password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />

      <button onClick={storePassword}>Store</button>

      {result && <p className="result">{result}</p>}
    </div>
  );
}

export default StorePassword;