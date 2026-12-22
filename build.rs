//! Build script generating a crisp multi-size app icon (`.ico`) and embedding
//! the Common Controls v6 / Per-Monitor DPI v2 manifest via `windres` on GNU Windows builds.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=nettoggle.manifest");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let Ok(out_dir_str) = env::var("OUT_DIR") else {
        return;
    };
    let out_dir = PathBuf::from(out_dir_str);
    let ico_path = out_dir.join("nettoggle.ico");
    let rc_path = out_dir.join("nettoggle.rc");
    let res_path = out_dir.join("nettoggle.res.o");

    let ico_bytes = generate_ico(&[16, 32, 48]);
    if fs::write(&ico_path, ico_bytes).is_err() {
        return;
    }

    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let manifest_path = Path::new(&manifest_dir).join("nettoggle.manifest");
    let ico_escaped = ico_path.to_string_lossy().replace('\\', "/");
    let manifest_escaped = manifest_path.to_string_lossy().replace('\\', "/");

    let rc_content = format!("1 ICON \"{ico_escaped}\"\n1 24 \"{manifest_escaped}\"\n");
    if fs::write(&rc_path, rc_content).is_err() {
        return;
    }

    let Some(windres) = find_windres() else {
        println!("cargo:warning=windres not found; skipping embedded icon and manifest");
        return;
    };

    let status = Command::new(windres)
        .arg("-i")
        .arg(&rc_path)
        .arg("-O")
        .arg("coff")
        .arg("-o")
        .arg(&res_path)
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
        Ok(s) => {
            println!("cargo:warning=windres exited with status {s}");
        }
        Err(err) => {
            println!("cargo:warning=failed to run windres: {err}");
        }
    }
}

fn find_windres() -> Option<String> {
    if Command::new("windres").arg("--version").output().is_ok() {
        return Some("windres".to_owned());
    }
    if let Ok(local) = env::var("LOCALAPPDATA") {
        let packages = Path::new(&local)
            .join("Microsoft")
            .join("WinGet")
            .join("Packages");
        if let Ok(entries) = fs::read_dir(packages) {
            for entry in entries.flatten() {
                let candidate = entry.path().join("mingw64").join("bin").join("windres.exe");
                if candidate.exists() {
                    return Some(candidate.to_string_lossy().into_owned());
                }
            }
        }
    }
    None
}

fn generate_ico(sizes: &[u32]) -> Vec<u8> {
    let mut images: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &size in sizes {
        images.push((size, build_bmp_icon_image(size)));
    }

    let header_len = 6 + images.len() * 16;
    let mut data_offset = header_len as u32;
    let mut out = Vec::new();

    // ICONDIR header
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type = icon
    out.extend_from_slice(&(images.len() as u16).to_le_bytes());

    for (size, bmp) in &images {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        out.push(dim); // width
        out.push(dim); // height
        out.push(0); // colors
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bit count
        out.extend_from_slice(&(bmp.len() as u32).to_le_bytes());
        out.extend_from_slice(&data_offset.to_le_bytes());
        data_offset = data_offset.saturating_add(bmp.len() as u32);
    }

    for (_, bmp) in images {
        out.extend_from_slice(&bmp);
    }
    out
}

fn build_bmp_icon_image(size: u32) -> Vec<u8> {
    let and_stride = size.div_ceil(32) * 4;
    let pixel_bytes = size * size * 4;
    let mask_bytes = and_stride * size;
    let mut out = Vec::with_capacity((40 + pixel_bytes + mask_bytes) as usize);

    // BITMAPINFOHEADER
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    out.extend_from_slice(&(size as i32).to_le_bytes()); // biWidth
    out.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&(pixel_bytes + mask_bytes).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    // Bottom-up BGRA pixels: rounded dark-slate shield with emerald toggle dot & crisp ring.
    let s = size as f32;
    let center = (s - 1.0) * 0.5;
    let outer_r = s * 0.46;
    let ring_r = s * 0.36;
    let core_r = s * 0.25;

    for row in (0..size).rev() {
        for col in 0..size {
            let dx = col as f32 - center;
            let dy = row as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let [r, g, b, a] = if dist <= core_r {
                [16u8, 185u8, 129u8, 255u8] // emerald #10B981
            } else if dist <= ring_r {
                [248u8, 250u8, 252u8, 255u8] // off-white ring
            } else if dist <= outer_r {
                [15u8, 23u8, 42u8, 255u8] // slate-900 badge
            } else {
                [0u8, 0u8, 0u8, 0u8]
            };
            out.extend_from_slice(&[b, g, r, a]);
        }
    }

    // AND mask (zeros because alpha channel controls transparency)
    out.resize(out.len() + mask_bytes as usize, 0);
    out
}
