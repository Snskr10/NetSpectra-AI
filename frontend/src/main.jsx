import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <div id="bg-anim" />
    <div id="bg-grid" />
    <App />
  </React.StrictMode>
);
