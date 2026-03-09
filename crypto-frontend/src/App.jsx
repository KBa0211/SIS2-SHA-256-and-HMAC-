import "./App.css";
import HashTool from "./components/HashTool";
import HmacTool from "./components/HmacTool";
import StorePassword from "./components/StorePassword";
import VerifyPassword from "./components/VerifyPassword";

function App() {
  return (
    <div style={{ padding: 40 }}>
      <h1>Crypto Toolkit</h1>

      <HashTool />
      <hr />

      <HmacTool />
      <hr />

      <StorePassword />
      <hr />

      <VerifyPassword />
    </div>
  );
}

export default App;