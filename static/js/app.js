/* FIMS. Frontend Interactions */

document.addEventListener("DOMContentLoaded", () => {
    const browseBtn = document.getElementById("browse-folder-btn");
    const folderInput = document.getElementById("folder-path-input");

    if (browseBtn && folderInput) {
        browseBtn.addEventListener("click", async () => {
            browseBtn.disabled = true;
            try {
                const resp = await fetch("/api/browse-folder");
                const data = await resp.json();
                if (data.ok && data.path) {
                    folderInput.value = data.path;
                } else if (!data.ok) {
                    alert(data.error || "Folder browser unavailable. Please paste the folder path manually.");
                }
            } catch (_err) {
                alert("Could not open folder dialog. Please enter the folder path manually.");
            } finally {
                browseBtn.disabled = false;
            }
        });
    }
});

function showHashModal(fileName, filePath, status, baselineHash, currentHash, lastModified, verifiedAt) {
    document.getElementById("modal-file-name").textContent = fileName;
    document.getElementById("modal-file-path").textContent = filePath;
    document.getElementById("modal-file-status").textContent = status;
    document.getElementById("modal-baseline-hash").textContent = baselineHash || "Not in trusted baseline";
    document.getElementById("modal-current-hash").textContent = currentHash || "Unavailable (Deleted or Error)";
    document.getElementById("modal-last-modified").textContent = lastModified || "N/A";
    document.getElementById("modal-verified-at").textContent = verifiedAt || "N/A";

    const matchBanner = document.getElementById("modal-match-banner");
    if (baselineHash && currentHash && baselineHash === currentHash) {
        matchBanner.className = "obsidian-alert obsidian-alert-success mb-3 small";
        matchBanner.textContent = "CRYPTOGRAPHIC MATCH: Current SHA-256 equals trusted baseline.";
    } else if (status === "DELETED") {
        matchBanner.className = "obsidian-alert obsidian-alert-danger mb-3 small";
        matchBanner.textContent = "FILE MISSING: Trusted baseline file no longer exists on disk.";
    } else if (status === "NEW") {
        matchBanner.className = "obsidian-alert obsidian-alert-info mb-3 small";
        matchBanner.textContent = "UNBASELINED FILE: File is not present in the trusted baseline.";
    } else {
        matchBanner.className = "obsidian-alert obsidian-alert-danger mb-3 small";
        matchBanner.textContent = "HASH MISMATCH: File contents have changed since baseline creation.";
    }

    if (window.bootstrap) {
        const modal = new bootstrap.Modal(document.getElementById("hashDetailsModal"));
        modal.show();
    }
}
