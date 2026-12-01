import { BrowserRouter, Route, Routes } from "react-router-dom";
import UstMenu from "./bilesenler/UstMenu";
import Analizler from "./sayfalar/Analizler";
import GenelBakis from "./sayfalar/GenelBakis";
import Grafik from "./sayfalar/Grafik";
import Plan from "./sayfalar/Plan";
import Savunma from "./sayfalar/Savunma";
import Yollar from "./sayfalar/Yollar";
import Zafiyetler from "./sayfalar/Zafiyetler";

export default function App() {
  return (
    <BrowserRouter>
      <UstMenu />
      <main className="mx-auto flex max-w-[1360px] flex-col gap-8 px-10 pt-14 pb-20">
        <Routes>
          <Route path="/" element={<GenelBakis />} />
          <Route path="/yollar" element={<Yollar />} />
          <Route path="/yollar/grafik" element={<Grafik />} />
          <Route path="/zafiyetler" element={<Zafiyetler />} />
          <Route path="/savunma" element={<Savunma />} />
          <Route path="/plan" element={<Plan />} />
          <Route path="/analizler" element={<Analizler />} />
          <Route path="*" element={<p>Bu sayfa yok.</p>} />
        </Routes>
      </main>
    </BrowserRouter>
  );
}
