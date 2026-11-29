/** 7x48 weekly schedule grid <-> 336-bit string converter & interactive DOM renderer. */

const DAYS = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];

export function bitStringToMatrix(bits) {
  const clean = (bits && bits.length === 336) ? bits : "1".repeat(336);
  const mat = [];
  for (let d = 0; d < 7; d++) {
    const row = [];
    for (let s = 0; s < 48; s++) row.push(clean[d * 48 + s] === "1" ? 1 : 0);
    mat.push(row);
  }
  return mat;
}

export function matrixToBitString(mat) {
  return mat.map((row) => row.map((v) => (v ? "1" : "0")).join("")).join("");
}

export function renderScheduleGrid(container, initialBits, onChange) {
  const mat = bitStringToMatrix(initialBits);
  container.innerHTML = "";
  const wrap = document.createElement("div");
  wrap.className = "sched-wrap";

  for (let d = 0; d < 7; d++) {
    const rowEl = document.createElement("div");
    rowEl.className = "sched-row";
    const lbl = document.createElement("span");
    lbl.className = "sched-day";
    lbl.textContent = DAYS[d];
    rowEl.appendChild(lbl);

    for (let s = 0; s < 48; s++) {
      const cell = document.createElement("div");
      cell.className = "sched-cell " + (mat[d][s] ? "on" : "off");
      const hh = String(Math.floor(s / 2)).padStart(2, "0");
      const mm = s % 2 === 0 ? "00" : "30";
      cell.title = `${DAYS[d]} ${hh}:${mm}`;
      cell.addEventListener("click", () => {
        mat[d][s] = mat[d][s] ? 0 : 1;
        cell.className = "sched-cell " + (mat[d][s] ? "on" : "off");
        onChange(matrixToBitString(mat));
      });
      rowEl.appendChild(cell);
    }
    wrap.appendChild(rowEl);
  }
  container.appendChild(wrap);
}
