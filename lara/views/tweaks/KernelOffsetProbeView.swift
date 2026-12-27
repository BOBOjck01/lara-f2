//
//  KernelOffsetProbeView.swift
//  lara
//
//  Online kernel offset probe and exporter.
//  Reads live kernel structures through the already-initialized KRW primitive
//  (Run Exploit), validates the loaded signed-profile offsets against the
//  running kernel, and exports a JSON report to Documents/.
//

import SwiftUI
import Foundation
import UIKit

struct KernelOffsetProbeCheck: Identifiable {
    let id = UUID()
    let name: String
    let ok: Bool
    let detail: String
}

struct KernelOffsetProbeResult {
    let checks: [KernelOffsetProbeCheck]
    let json: String
    let url: URL?
    let error: String?
}

enum KernelOffsetProbeRunner {
    static func u32(_ addr: UInt64) -> UInt32 {
        return ds_kread32(addr)
    }

    static func u64(_ addr: UInt64) -> UInt64? {
        var v: UInt64 = 0
        if ds_kread64_checked(addr, &v) {
            return v
        }
        return nil
    }

    static func hex(_ v: UInt64) -> String {
        return String(format: "0x%llx", v)
    }

    static func readCString(_ addr: UInt64, maxLen: Int) -> String {
        var bytes: [UInt8] = []
        for i in 0..<maxLen {
            let b = ds_kread8(addr + UInt64(i))
            if b == 0 { break }
            if b < 0x20 || b > 0x7e { break }
            bytes.append(b)
        }
        return String(bytes: bytes, encoding: .utf8) ?? ""
    }

    static func run() -> KernelOffsetProbeResult {
        var checks: [KernelOffsetProbeCheck] = []
        func add(_ name: String, _ ok: Bool, _ detail: String) {
            checks.append(KernelOffsetProbeCheck(name: name, ok: ok, detail: detail))
        }

        guard ds_is_ready() else {
            return KernelOffsetProbeResult(
                checks: [],
                json: "",
                url: nil,
                error: "Kernel R/W is not ready. Run Run Exploit first."
            )
        }

        let machine = String(cString: lara_profile_current_machine())
        let build = String(cString: lara_profile_current_build())
        let source = String(cString: lara_profile_selected_source())
        let kernelBase = ds_get_kernel_base()
        let kernelSlide = ds_get_kernel_slide()
        let ourProc = ds_get_our_proc()
        let ourTask = ds_get_our_task()
        let vaBits = Int(lara_profile_va_bits())
        let wide = lara_profile_is_wide_va()
        let tagMode = Int(lara_profile_wide_tag_mode())

        add("Profile loaded", lara_profile_ready(), "\(machine) / \(build) · \(source)")
        add("Kernel base", kernelBase != 0, hex(kernelBase))
        add("Kernel slide", kernelSlide != 0, hex(kernelSlide))
        add("Wide VA / MTE", true, "va_bits=\(vaBits) wide=\(wide ? 1 : 0) tag_mode=\(tagMode)")

        // Mach-O header at kernel base.
        let magic = u32(kernelBase)
        add("kernel_base Mach-O magic", magic == 0xfeedfacf, String(format: "0x%08x", magic))

        // Process identity.
        add("our proc", ourProc != 0 && ds_isvalid(ourProc), hex(ourProc))
        add("our task", ourTask != 0 && ds_isvalid(ourTask), hex(ourTask))

        let pid = u32(ourProc + UInt64(off_proc_p_pid))
        add("off_proc_p_pid", pid == UInt32(getpid()), "read=\(pid) expected=\(getpid())")

        let name = readCString(ourProc + UInt64(off_proc_p_name), maxLen: 32)
        add("off_proc_p_name", !name.isEmpty, name)

        let procRO = u64(ourProc + UInt64(off_proc_p_proc_ro)) ?? 0
        add("off_proc_p_proc_ro", procRO != 0 && ds_isvalid(procRO), hex(procRO))

        let taskFromProc = u64(procRO + UInt64(off_proc_ro_pr_task)) ?? 0
        add("off_proc_ro_pr_task", taskFromProc == ourTask, "read=\(hex(taskFromProc))")

        let ucred = u64(procRO + UInt64(off_proc_ro_p_ucred)) ?? 0
        add("off_proc_ro_p_ucred", ucred != 0 && ds_isvalid(ucred), hex(ucred))

        // task -> vm_map / ipc_space / threads.
        let vmMap = u64(ourTask + UInt64(off_task_map)) ?? 0
        add("off_task_map", vmMap != 0 && ds_isvalid(vmMap), hex(vmMap))

        let itkSpace = u64(ourTask + UInt64(off_task_itk_space)) ?? 0
        add("off_task_itk_space", itkSpace != 0 && ds_isvalid(itkSpace), hex(itkSpace))

        let ipcTable = u64(itkSpace + UInt64(off_ipc_space_is_table)) ?? 0
        add("off_ipc_space_is_table", ipcTable != 0 && ds_isvalid(ipcTable), hex(ipcTable))

        // proc -> filedesc -> ofiles.
        let filedesc = u64(ourProc + UInt64(off_proc_p_fd)) ?? 0
        add("off_proc_p_fd", filedesc != 0 && ds_isvalid(filedesc), hex(filedesc))
        let ofiles = u64(filedesc + UInt64(off_filedesc_fd_ofiles)) ?? 0
        add("off_filedesc_fd_ofiles", ofiles != 0 && ds_isvalid(ofiles), hex(ofiles))

        // Thread list walk and tro validation.
        var threadCount = 0
        var troValidCount = 0
        var tcpu = u64(ourTask + UInt64(off_task_threads_next)) ?? 0
        var prev: UInt64 = 0
        if tcpu != 0 && ds_isvalid(tcpu) {
            let headAddr = ourTask + UInt64(off_task_threads_next)
            for _ in 0..<16 {
                if tcpu == 0 || tcpu == prev || tcpu == headAddr || !ds_isvalid(tcpu) { break }
                threadCount += 1
                prev = tcpu
                let tro = u64(tcpu + UInt64(off_thread_t_tro)) ?? 0
                if tro != 0 && ds_isvalid(tro) {
                    let troTask = u64(tro + UInt64(off_thread_ro_tro_task)) ?? 0
                    let troProc = u64(tro + UInt64(off_thread_ro_tro_proc)) ?? 0
                    if troTask == ourTask && troProc != 0 {
                        troValidCount += 1
                    }
                }
                let next = u64(tcpu + UInt64(off_thread_task_threads_next)) ?? 0
                if next == 0 || !ds_isvalid(next) { break }
                tcpu = next
            }
        }
        add("off_task_threads_next", threadCount > 0, "walked \(threadCount) thread(s)")
        add("off_thread_t_tro / tro_task / tro_proc", troValidCount > 0,
            "matched \(troValidCount)/\(threadCount)")

        // Export all loaded offsets + probe results.
        let offsets = (alloffs() as? [String: Any]) ?? [:]
        var extra: [String: Any] = [:]
        extra["va_bits"] = Int(gProfileExtra.va_bits)
        extra["va_top_byte_tag"] = Int(gProfileExtra.va_top_byte_tag)
        extra["va_tag_bits"] = Int(gProfileExtra.va_tag_bits)
        extra["va_tag_mask"] = String(format: "0x%llx", gProfileExtra.va_tag_mask)
        extra["va_tag_shift"] = Int(gProfileExtra.va_tag_shift)
        extra["wide_va"] = wide
        extra["tag_mode"] = tagMode
        extra["kernel_base"] = hex(kernelBase)
        extra["kernel_slide"] = hex(kernelSlide)
        extra["our_proc"] = hex(ourProc)
        extra["our_task"] = hex(ourTask)
        extra["profile_source"] = source
        extra["kernel_uuid"] = String(cString: lara_profile_current_kernel_uuid())

        let checkItems: [[String: Any]] = checks.map { c in
            ["name": c.name, "ok": c.ok, "detail": c.detail]
        }
        let root: [String: Any] = [
            "schema": "lara-kernel-offsets-probe/v1",
            "generated_at": ISO8601DateFormatter().string(from: Date()),
            "machine": machine,
            "build": build,
            "offset_count": offsets.count,
            "offsets": offsets,
            "extra": extra,
            "checks": checkItems,
            "all_passed": checks.allSatisfy { $0.ok }
        ]

        var jsonString = ""
        if JSONSerialization.isValidJSONObject(root),
           let data = try? JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys]),
           let text = String(data: data, encoding: .utf8) {
            jsonString = text
        } else {
            jsonString = "{\"error\":\"json serialization failed\"}"
        }

        var savedURL: URL?
        if let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
            let safeMachine = machine.replacingOccurrences(of: ",", with: "_")
            let stamp = Int(Date().timeIntervalSince1970)
            let url = docs.appendingPathComponent("kernel-offsets-\(safeMachine)-\(build)-\(stamp).json")
            let latest = docs.appendingPathComponent("kernel-offsets-latest.json")
            do {
                try jsonString.write(to: url, atomically: true, encoding: .utf8)
                try jsonString.write(to: latest, atomically: true, encoding: .utf8)
                savedURL = url
            } catch {
                savedURL = nil
            }
        }

        return KernelOffsetProbeResult(checks: checks, json: jsonString, url: savedURL, error: nil)
    }
}

struct KernelOffsetProbeView: View {
    @ObservedObject private var mgr = laramgr.shared
    @State private var running = false
    @State private var checks: [KernelOffsetProbeCheck] = []
    @State private var jsonText = ""
    @State private var savedURL: URL?
    @State private var errorText: String?
    @State private var copied = false

    var body: some View {
        List {
            Section {
                if !mgr.dsready {
                    Text("Kernel R/W is not ready. Run Run Exploit first.")
                        .foregroundColor(.secondary)
                }
                Button {
                    runProbe()
                } label: {
                    HStack(spacing: 8) {
                        if running { ProgressView().controlSize(.small) }
                        Text(running ? "Probing…" : "Run Online Probe & Export")
                            .fontWeight(.semibold)
                    }
                    .frame(maxWidth: .infinity)
                }
                .disabled(running || !mgr.dsready)
            } header: {
                HeaderLabel(text: "Kernel Offset Probe", icon: "tablecells")
            } footer: {
                Text("Reads live kernel structures through the current KRW session, validates the loaded signed-profile offsets, and saves a JSON report to Documents/kernel-offsets-latest.json.")
            }

            if let errorText {
                Section {
                    Text(errorText).foregroundColor(.red)
                }
            }

            if !checks.isEmpty {
                Section {
                    ForEach(checks) { c in
                        HStack(alignment: .top) {
                            Image(systemName: c.ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
                                .foregroundColor(c.ok ? .green : .red)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(c.name).font(.body)
                                Text(c.detail).font(.caption).foregroundColor(.secondary).monospaced()
                            }
                        }
                    }
                } header: {
                    HeaderLabel(text: "Checks", icon: "checklist")
                }
            }

            if !jsonText.isEmpty {
                Section {
                    Button {
                        UIPasteboard.general.string = jsonText
                        copied = true
                    } label: {
                        Text(copied ? "Copied JSON" : "Copy JSON")
                    }
                    if let savedURL {
                        ShareLink(item: savedURL) {
                            Text("Share JSON file")
                        }
                        Text(savedURL.lastPathComponent)
                            .font(.caption)
                            .foregroundColor(.secondary)
                            .monospaced()
                    }
                    Text(jsonText)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                } header: {
                    HeaderLabel(text: "Export", icon: "document")
                }
            }
        }
        .navigationTitle("Kernel Offsets")
    }

    private func runProbe() {
        guard !running else { return }
        running = true
        errorText = nil
        copied = false
        DispatchQueue.global(qos: .userInitiated).async {
            let result = KernelOffsetProbeRunner.run()
            DispatchQueue.main.async {
                running = false
                checks = result.checks
                jsonText = result.json
                savedURL = result.url
                errorText = result.error
            }
        }
    }
}
