const API = "http://localhost:3000/api";

export const hashText = async (text) => {
  const res = await fetch(`${API}/hash`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text })
  });
  return res.json();
};

export const createHmac = async (key, message) => {
  const res = await fetch(`${API}/hmac`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ key, message })
  });
  return res.json();
};

export const storePassword = async (username, password) => {
  const res = await fetch(`${API}/password/store`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password })
  });
  return res.json();
};

export const verifyPassword = async (username, password) => {
  const res = await fetch(`${API}/password/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password })
  });
  return res.json();
};