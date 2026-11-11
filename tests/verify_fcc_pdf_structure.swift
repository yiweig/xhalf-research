// T-009 (independent validator) — bounded structural sanity check for the FCC PDFs.
//
// READ-ONLY. Uses the system PDFKit framework (no install required); it does not
// modify, re-save or extract images from the documents.
//
// What it reports, per file:
//   * PDFKit page count            (compare with hardware/fcc-notes.md §2: 12/11/7)
//   * first/last page's printed "Page: N of M" label (internal pagination check)
//   * document Info metadata       (Title/Author/Creator/Producer/dates)
//   * whether the document is locked or encrypted
//
// What it deliberately does NOT do: inspect photograph contents or chip markings
// (that is T-008's scope, not the validator's).
//
// Run:  swift tests/verify_fcc_pdf_structure.swift hardware/fcc-filings/*.pdf

import Foundation
import PDFKit

func pageLabel(_ s: String) -> String {
    if let r = s.range(of: "Page: ") {
        return String(s[r.lowerBound...].prefix(24)).replacingOccurrences(of: "\n", with: " ")
    }
    return "<no printed page label>"
}

var anyUnreadable = false

for path in CommandLine.arguments.dropFirst() {
    print("== \(path)")
    guard let doc = PDFDocument(url: URL(fileURLWithPath: path)) else {
        print("   UNREADABLE (PDFKit could not open it)")
        anyUnreadable = true
        continue
    }

    print("   pages: \(doc.pageCount)   locked: \(doc.isLocked)   encrypted: \(doc.isEncrypted)")

    if doc.pageCount > 0 {
        let first = pageLabel(doc.page(at: 0)?.string ?? "")
        let last = pageLabel(doc.page(at: doc.pageCount - 1)?.string ?? "")
        print("   printed pagination: first=[\(first)]  last=[\(last)]")
    }

    let attrs = doc.documentAttributes ?? [:]
    for key in [PDFDocumentAttribute.titleAttribute,
                .authorAttribute,
                .creatorAttribute,
                .producerAttribute,
                .creationDateAttribute,
                .modificationDateAttribute] {
        if let value = attrs[key] { print("   \(key.rawValue): \(value)") }
    }
}

exit(anyUnreadable ? 2 : 0)
