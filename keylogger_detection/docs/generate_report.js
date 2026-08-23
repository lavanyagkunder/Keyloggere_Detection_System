const fs = require("fs");
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, AlignmentType,
  Table, TableRow, TableCell, WidthType, BorderStyle, ShadingType,
  ImageRun, PageBreak, LevelFormat, PageOrientation,
} = require("docx");

const ACCENT = "1D6FB8";
const HEAD_SHADE = "E6F1FB";

function h(text, level) {
  return new Paragraph({ text, heading: level, spacing: { before: 280, after: 140 } });
}
function p(text, opts = {}) {
  return new Paragraph({
    children: [new TextRun({ text, ...opts })],
    spacing: { after: 160 },
    alignment: opts.alignment || AlignmentType.JUSTIFIED,
  });
}
function bullet(text) {
  return new Paragraph({
    text,
    bullet: { level: 0 },
    spacing: { after: 80 },
  });
}
function cell(text, opts = {}) {
  return new TableCell({
    width: { size: opts.width || 2500, type: WidthType.DXA },
    shading: opts.shade ? { type: ShadingType.CLEAR, fill: HEAD_SHADE } : undefined,
    children: [new Paragraph({
      children: [new TextRun({ text, bold: !!opts.bold, size: 20 })],
    })],
  });
}

const teamMembers = [
  "Abhikhya B L (1AJ23CY002)",
  "Amulya D (1AJ23CY006)",
  "Lavanya (1AJ23CY030)",
  "Moulya H D (1AJ23CY039)",
];

const doc = new Document({
  sections: [
    // ---------------- Title page ----------------
    {
      properties: { page: { size: { width: 12240, height: 15840 } } },
      children: [
        new Paragraph({ text: "", spacing: { after: 800 } }),
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [new TextRun({ text: "Cambridge Institute of Technology — North Campus", bold: true, size: 26 })],
          spacing: { after: 80 },
        }),
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [new TextRun({ text: "Department of Computer Science & Engineering (Cyber Security)", size: 22 })],
          spacing: { after: 600 },
        }),
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [new TextRun({ text: "Mini Project Phase I — Report", size: 22, italics: true })],
          spacing: { after: 400 },
        }),
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [new TextRun({ text: "Keylogger Detection System", bold: true, size: 40, color: ACCENT })],
          spacing: { after: 200 },
        }),
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [new TextRun({ text: "A Behavior-Based, Machine-Learning Approach to Detecting Keylogging Software", italics: true, size: 22 })],
          spacing: { after: 900 },
        }),
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [new TextRun({ text: "Under the guidance of", size: 20 })],
          spacing: { after: 80 },
        }),
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [new TextRun({ text: "Prof. Krishnamurthy R", bold: true, size: 22 })],
          spacing: { after: 700 },
        }),
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [new TextRun({ text: "Submitted by", size: 20 })],
          spacing: { after: 80 },
        }),
        ...teamMembers.map(m => new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [new TextRun({ text: m, size: 22 })],
          spacing: { after: 60 },
        })),
        new Paragraph({ children: [new PageBreak()] }),
      ],
    },

    // ---------------- Main body ----------------
    {
      properties: { page: { size: { width: 12240, height: 15840 } } },
      children: [
        h("Abstract", HeadingLevel.HEADING_1),
        p("Keyloggers are a class of malicious software that covertly record keystrokes to steal credentials, banking information, and personal communications. Traditional antivirus software relies primarily on signature matching, which is ineffective against new, modified, or polymorphic keyloggers. This project presents a lightweight, behavior-based Keylogger Detection System that monitors running processes and correlates their disk I/O activity with system-wide keystroke timing. A supervised RandomForest classifier and an unsupervised IsolationForest anomaly detector are trained on a feature set describing process behavior — CPU/memory footprint, window visibility, autostart persistence, code-signing status, and keystroke-to-I/O correlation — to flag processes that behave like keyloggers regardless of whether their signature is already known. The system logs alerts to a local database and exposes them through a live dashboard, giving a real-time, adaptive alternative to purely signature-based tools."),

        h("Table of Contents", HeadingLevel.HEADING_1),
        ...[
          "1. Introduction",
          "2. Problem Statement",
          "3. Existing Work / Literature Survey",
          "4. Proposed Approach",
          "5. System Architecture",
          "6. Modular Description",
          "7. Implementation Details",
          "8. Results and Evaluation",
          "9. Testing",
          "10. Advantages and Limitations",
          "11. Future Enhancements",
          "12. Conclusion",
          "References",
        ].map(t => new Paragraph({ text: t, spacing: { after: 60 } })),
        new Paragraph({ children: [new PageBreak()] }),

        h("1. Introduction", HeadingLevel.HEADING_1),
        p("Keyloggers run silently in the background, recording every keystroke a user makes and transmitting or storing it for later retrieval by an attacker. They are widely used for identity theft, banking fraud, corporate espionage, and general surveillance. Because a keylogger's core function — reading keyboard input — looks superficially similar to many legitimate background utilities (chat clients, accessibility tools, remote-desktop helpers), detecting it reliably requires observing how a process behaves over time rather than simply checking it against a static list of known-bad files."),
        p("Signature-based antivirus tools compare a file's hash or byte pattern against a database of known malware. This approach fails against new or recompiled keyloggers whose signature has never been seen before. Heuristic tools improve on this slightly but tend to generate a high rate of false positives. The system proposed here instead uses AI-driven, behavior-based detection: it builds a statistical picture of what a keylogger tends to do (write to disk shortly after keystrokes, hide its window, persist across reboots, avoid code-signing) and scores every running process against that picture in real time."),

        h("2. Problem Statement", HeadingLevel.HEADING_1),
        bullet("Signature-based methods detect only previously catalogued keyloggers."),
        bullet("Heuristic methods that rely on simple rule sets often produce false positives."),
        bullet("Advanced or repackaged keyloggers evade static detection entirely."),
        bullet("There is a need for an accurate, real-time detection system that generalizes to unseen keylogging behavior without requiring heavy resource usage."),

        h("3. Existing Work / Literature Survey", HeadingLevel.HEADING_1),
        p("Antivirus suites (e.g., Windows Defender, commercial AV engines) rely predominantly on signature and reputation databases, which are effective against widespread, previously-catalogued threats but ineffective against unknown or custom-built keyloggers. Heuristic engines add rule-based checks (e.g., \u201cflag any process hooking the keyboard API\u201d) but cannot distinguish malicious hooks from legitimate ones used by input-method editors, screen readers, and remote-access tools, leading to false positives. Research-grade AI-based detectors using deep packet inspection or full system-call tracing achieve strong accuracy but are computationally heavy and unsuitable for continuous consumer-grade background monitoring. This project targets the gap between these extremes: a lightweight feature set (10 dimensions per process) that is cheap to compute every few seconds, combined with a small, fast-to-train ensemble model."),

        h("4. Proposed Approach", HeadingLevel.HEADING_1),
        bullet("Continuously monitor system processes and system-wide keystroke timing."),
        bullet("Extract a compact behavioral feature vector per process every sampling interval."),
        bullet("Score each process with both an unsupervised anomaly detector (IsolationForest) and a supervised classifier (RandomForest) trained on labeled behavioral patterns."),
        bullet("Require consecutive suspicious samples before raising an alert, to suppress one-off false positives from normal bursty I/O."),
        bullet("Log every alert with a human-readable explanation and surface it on a live dashboard."),

        h("5. System Architecture", HeadingLevel.HEADING_1),
        p("The system is organized as a five-stage pipeline. The Process Monitor and Keystroke Monitor run concurrently and feed the Feature Extractor, which produces a fixed-length numeric vector per process per sampling tick. The ML Detection Engine scores each vector; the Alert Manager applies a debounce rule and writes confirmed alerts to a SQLite database, which the Live Dashboard polls and displays."),
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [new ImageRun({
            data: fs.readFileSync(__dirname + "/architecture_diagram.png"),
            transformation: { width: 430, height: 484 },
            type: "png",
          })],
          spacing: { after: 200 },
        }),

        h("6. Modular Description", HeadingLevel.HEADING_1),
        new Table({
          width: { size: 9500, type: WidthType.DXA },
          rows: [
            new TableRow({ children: [cell("Module", { shade: true, bold: true, width: 2400 }), cell("Responsibility", { shade: true, bold: true, width: 7100 })] }),
            new TableRow({ children: [cell("process_monitor.py", { width: 2400 }), cell("Enumerates running processes; extracts CPU/memory/I-O, window visibility, autostart persistence, code-signing, and suspicious-path features via psutil and the Windows registry/API.", { width: 7100 })] }),
            new TableRow({ children: [cell("keystroke_monitor.py", { width: 2400 }), cell("Tracks system-wide keystroke event timestamps only (never key content) to provide the timing signal used for correlation.", { width: 7100 })] }),
            new TableRow({ children: [cell("feature_extractor.py", { width: 2400 }), cell("Combines process and keystroke samples over a rolling window into a 10-dimensional feature vector, including the keystroke\u2013I/O correlation coefficient.", { width: 7100 })] }),
            new TableRow({ children: [cell("train_model.py", { width: 2400 }), cell("Generates a labeled synthetic training set capturing normal vs. keylogger-like behavior statistics and trains the IsolationForest and RandomForest models.", { width: 7100 })] }),
            new TableRow({ children: [cell("detector.py", { width: 2400 }), cell("Runs the live monitoring loop, scores each process, applies the consecutive-hit debounce rule, and writes alerts.", { width: 7100 })] }),
            new TableRow({ children: [cell("database.py", { width: 2400 }), cell("SQLite persistence layer for alert history.", { width: 7100 })] }),
            new TableRow({ children: [cell("gui.py", { width: 2400 }), cell("Tkinter dashboard that polls and displays recent alerts for live demonstration.", { width: 7100 })] }),
          ],
        }),

        new Paragraph({ children: [new PageBreak()] }),
        h("7. Implementation Details", HeadingLevel.HEADING_1),
        h("7.1 Technology Stack", HeadingLevel.HEADING_2),
        new Table({
          width: { size: 9500, type: WidthType.DXA },
          rows: [
            new TableRow({ children: [cell("Component", { shade: true, bold: true, width: 3000 }), cell("Choice", { shade: true, bold: true, width: 6500 })] }),
            new TableRow({ children: [cell("Language", { width: 3000 }), cell("Python 3.x", { width: 6500 })] }),
            new TableRow({ children: [cell("Process introspection", { width: 3000 }), cell("psutil (cross-platform), pywin32 (Windows registry / window APIs)", { width: 6500 })] }),
            new TableRow({ children: [cell("Keystroke timing", { width: 3000 }), cell("pynput global listener (timestamps only)", { width: 6500 })] }),
            new TableRow({ children: [cell("ML models", { width: 3000 }), cell("scikit-learn \u2014 IsolationForest, RandomForestClassifier, StandardScaler", { width: 6500 })] }),
            new TableRow({ children: [cell("Persistence", { width: 3000 }), cell("SQLite via the standard library sqlite3 module", { width: 6500 })] }),
            new TableRow({ children: [cell("Dashboard", { width: 3000 }), cell("Tkinter", { width: 6500 })] }),
            new TableRow({ children: [cell("Hardware target", { width: 3000 }), cell("Intel i3 or higher, 4\u20138 GB RAM, 250 GB HDD/SSD", { width: 6500 })] }),
          ],
        }),

        h("7.2 Feature Vector", HeadingLevel.HEADING_2),
        p("Every process is represented by a 10-dimensional feature vector, recomputed every sampling interval (default 5 seconds) over a 12-sample (60-second) rolling window:"),
        ...["cpu_percent", "memory_percent", "num_threads", "io_write_bytes_per_sec",
          "network_connections", "has_visible_window", "is_suspicious_path",
          "is_autostart", "is_signed", "keystroke_io_correlation"].map(f => bullet(f)),
        p("The final feature, keystroke_io_correlation, is the Pearson correlation coefficient between the process's per-tick disk-write rate and the system's per-tick keystroke rate over the rolling window. A process whose writes consistently spike alongside typing activity — the defining behavior of a keylogger — produces a correlation close to +1, while unrelated background processes hover near 0."),

        h("7.3 Model Training", HeadingLevel.HEADING_2),
        p("Because collecting real keylogger malware samples is both risky and outside the scope of an academic prototype, the classifier is trained on a synthetic dataset that encodes the statistical behavior described in security literature: keylogger-like processes are simulated with low CPU footprint, few threads, disk-write bursts elevated above baseline, no visible window, frequent autostart persistence, rare code-signing, and high keystroke\u2013I/O correlation, while normal processes are simulated with the opposite tendencies. This keeps model development safe and reproducible while still exercising the full detection pipeline end-to-end; deployment-grade validation should additionally be run against known malware samples inside an isolated virtual machine, which is noted as future work."),
        p("Two models are trained on the same feature set:"),
        bullet("IsolationForest — an unsupervised anomaly detector trained only on normal-behavior samples, used to catch process behavior that doesn't match any known pattern at all."),
        bullet("RandomForestClassifier — a supervised model trained on the full labeled set, used to give a calibrated probability that a given process is keylogger-like."),
        p("A process is flagged only once it triggers either model on two consecutive sampling ticks, which suppresses one-off false positives caused by normal bursty disk activity."),

        new Paragraph({ children: [new PageBreak()] }),
        h("8. Results and Evaluation", HeadingLevel.HEADING_1),
        p("The models were trained on a synthetic dataset of 4,400 samples (4,000 normal, 400 keylogger-like) with a 75/25 train\u2013test split. Results on the held-out test set:"),
        new Table({
          width: { size: 9500, type: WidthType.DXA },
          rows: [
            new TableRow({ children: [cell("Model", { shade: true, bold: true, width: 2600 }), cell("Class", { shade: true, bold: true, width: 2000 }), cell("Precision", { shade: true, bold: true, width: 1600 }), cell("Recall", { shade: true, bold: true, width: 1600 }), cell("F1-score", { shade: true, bold: true, width: 1700 })] }),
            new TableRow({ children: [cell("RandomForest", { width: 2600 }), cell("normal", { width: 2000 }), cell("1.00", { width: 1600 }), cell("1.00", { width: 1600 }), cell("1.00", { width: 1700 })] }),
            new TableRow({ children: [cell("RandomForest", { width: 2600 }), cell("keylogger-like", { width: 2000 }), cell("1.00", { width: 1600 }), cell("0.97", { width: 1600 }), cell("0.98", { width: 1700 })] }),
            new TableRow({ children: [cell("IsolationForest", { width: 2600 }), cell("normal", { width: 2000 }), cell("1.00", { width: 1600 }), cell("0.95", { width: 1600 }), cell("0.97", { width: 1700 })] }),
            new TableRow({ children: [cell("IsolationForest", { width: 2600 }), cell("keylogger-like", { width: 2000 }), cell("0.65", { width: 1600 }), cell("1.00", { width: 1600 }), cell("0.79", { width: 1700 })] }),
          ],
        }),
        new Paragraph({ text: "", spacing: { after: 160 } }),
        p("RandomForest achieved an ROC-AUC of 1.0000 on this synthetic benchmark. The IsolationForest catches every keylogger-like sample (recall 1.00) at the cost of more false positives on the anomaly class (precision 0.65), which is expected of an unsupervised model and is exactly why the pipeline pairs it with the supervised classifier and a consecutive-hit debounce before an alert is finally raised."),
        p("Feature importance from the RandomForest confirms the design hypothesis: keystroke_io_correlation is the single strongest predictor (40.1% importance), followed by num_threads (24.7%) and has_visible_window (14.6%) \u2014 exactly the signals the architecture was built around."),
        new Table({
          width: { size: 9500, type: WidthType.DXA },
          rows: [
            new TableRow({ children: [cell("Feature", { shade: true, bold: true, width: 5500 }), cell("Importance", { shade: true, bold: true, width: 4000 })] }),
            new TableRow({ children: [cell("keystroke_io_correlation", { width: 5500 }), cell("0.4012", { width: 4000 })] }),
            new TableRow({ children: [cell("num_threads", { width: 5500 }), cell("0.2468", { width: 4000 })] }),
            new TableRow({ children: [cell("has_visible_window", { width: 5500 }), cell("0.1463", { width: 4000 })] }),
            new TableRow({ children: [cell("is_signed", { width: 5500 }), cell("0.0904", { width: 4000 })] }),
            new TableRow({ children: [cell("cpu_percent", { width: 5500 }), cell("0.0668", { width: 4000 })] }),
            new TableRow({ children: [cell("is_suspicious_path", { width: 5500 }), cell("0.0179", { width: 4000 })] }),
            new TableRow({ children: [cell("is_autostart", { width: 5500 }), cell("0.0153", { width: 4000 })] }),
            new TableRow({ children: [cell("memory_percent", { width: 5500 }), cell("0.0130", { width: 4000 })] }),
            new TableRow({ children: [cell("io_write_bytes_per_sec", { width: 5500 }), cell("0.0017", { width: 4000 })] }),
            new TableRow({ children: [cell("network_connections", { width: 5500 }), cell("0.0006", { width: 4000 })] }),
          ],
        }),

        new Paragraph({ children: [new PageBreak()] }),
        h("9. Testing", HeadingLevel.HEADING_1),
        p("The platform-independent logic (feature extraction math and synthetic dataset generation/training) is covered by an automated pytest suite (tests/test_core.py), including unit tests that verify:"),
        bullet("Feature vectors have the correct dimensionality."),
        bullet("The correlation feature correctly rises when a process's I/O tracks keystroke bursts, and stays at zero for constant, keystroke-independent I/O."),
        bullet("Per-process history is correctly pruned when a process exits."),
        bullet("The synthetic dataset is shaped and labeled as expected, and the two classes are statistically separable on the key correlation feature."),
        bullet("The full training pipeline runs end-to-end and produces valid model artifacts."),
        p("All six fast unit tests pass. Windows-specific components (registry autostart lookup, window-visibility check, code-signing check) depend on OS APIs unavailable in a Linux CI sandbox and should be exercised manually on the target Windows machine before deployment."),

        h("10. Advantages and Limitations", HeadingLevel.HEADING_1),
        h("10.1 Advantages", HeadingLevel.HEADING_2),
        bullet("Detects previously unseen keyloggers by behavior rather than signature."),
        bullet("Lightweight: a 10-feature vector per process, computed every few seconds, is cheap compared to full system-call tracing."),
        bullet("Debounced alerting reduces false positives from ordinary bursty disk activity."),
        bullet("Keystroke monitoring records only timing, never content, avoiding the privacy risk of a naive \u201cmonitor everything\u201d approach."),
        h("10.2 Limitations", HeadingLevel.HEADING_2),
        bullet("Trained on synthetic behavioral data; real-world validation against live malware samples in an isolated VM is required before production use."),
        bullet("A sufficiently sophisticated keylogger that throttles its writes, mimics legitimate I/O timing, or injects into a trusted signed process could evade the current feature set."),
        bullet("Windows-specific checks (registry, window enumeration, signature verification) do not run on other operating systems without adaptation."),

        h("11. Future Enhancements", HeadingLevel.HEADING_1),
        bullet("Replace the placeholder code-signing check with a full WinVerifyTrust Authenticode validation."),
        bullet("Add kernel-level keyboard hook enumeration for a direct, rather than purely inferential, signal."),
        bullet("Validate against real malware samples in an isolated sandbox/VM to calibrate thresholds."),
        bullet("Extend the feature set with network destination reputation for exfiltration detection."),
        bullet("Package as a Windows service with tray-icon alerts in place of the demo Tkinter dashboard."),

        h("12. Conclusion", HeadingLevel.HEADING_1),
        p("This project demonstrates that a lightweight, behavior-based feature set \u2014 centered on the correlation between a process's disk writes and system-wide keystroke timing \u2014 can separate keylogger-like behavior from normal application behavior with high accuracy on a controlled benchmark. Combining an unsupervised IsolationForest with a supervised RandomForest, and requiring consecutive suspicious observations before alerting, gives a practical balance between catching unknown threats and avoiding alert fatigue. The resulting prototype runs continuously with modest resource usage and provides a real-time, adaptive alternative to purely signature-based antivirus detection."),

        h("References", HeadingLevel.HEADING_1),
        p("[1] Pedregosa, F. et al. \u201cScikit-learn: Machine Learning in Python.\u201d Journal of Machine Learning Research, 2011."),
        p("[2] Liu, F. T., Ting, K. M., & Zhou, Z. H. \u201cIsolation Forest.\u201d IEEE International Conference on Data Mining, 2008."),
        p("[3] Breiman, L. \u201cRandom Forests.\u201d Machine Learning, 45(1), 5\u201332, 2001."),
        p("[4] psutil documentation \u2014 https://psutil.readthedocs.io"),
        p("[5] pynput documentation \u2014 https://pynput.readthedocs.io"),
      ],
    },
  ],
});

Packer.toBuffer(doc).then((buffer) => {
  fs.writeFileSync(__dirname + "/Keylogger_Detection_System_Report.docx", buffer);
  console.log("Report written.");
});
