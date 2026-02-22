# plot_and_report.py
import pandas as pd
import matplotlib.pyplot as plt
from docx import Document
from docx.shared import Inches

df = pd.read_csv("results.csv")
# Example plot 1: revocation latency vs method for file=100MB on LAN
sel = df[(df.fileMB==100) & (df.network=="LAN")]
plt.figure(figsize=(8,4))
plt.bar(sel.method, sel.revocationLatencyMs)
plt.title("Revocation latency (ms) — file 100MB (LAN)")
plt.ylabel("Latency (ms)")
plt.savefig("latency_100MB_LAN.png", dpi=200)
plt.close()

# Example plot 2: bandwidth vs method for file=100MB on LAN
plt.figure(figsize=(8,4))
plt.bar(sel.method, sel.bandwidthMB)
plt.title("Bandwidth used (MB) — file 100MB (LAN)")
plt.ylabel("Bandwidth (MB)")
plt.savefig("bandwidth_100MB_LAN.png", dpi=200)
plt.close()

# Example plot 3: residual leakage %
plt.figure(figsize=(8,4))
plt.bar(sel.method, sel.residualLeakagePct)
plt.title("Residual leakage (%) — file 100MB (LAN)")
plt.ylabel("Leakage (%)")
plt.savefig("leakage_100MB_LAN.png", dpi=200)
plt.close()

# Create Word report
doc = Document()
doc.add_heading("Smarter Page Cache - Simulation Results", level=1)
doc.add_paragraph("These charts were generated from simulator results (results.csv).")
doc.add_paragraph("Configuration: file=100MB, network=LAN, cache sizes vary. Methods: PLUTUS, PRE, DES, FULL.")
doc.add_heading("Revocation latency", level=2)
doc.add_picture("latency_100MB_LAN.png", width=Inches(6))
doc.add_heading("Bandwidth used", level=2)
doc.add_picture("bandwidth_100MB_LAN.png", width=Inches(6))
doc.add_heading("Residual leakage", level=2)
doc.add_picture("leakage_100MB_LAN.png", width=Inches(6))
doc.save("Simulation_Report.docx")
print("Report saved to Simulation_Report.docx")
