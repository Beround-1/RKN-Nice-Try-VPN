use tao::window::Icon;

use crate::themes::{self, Rgb};

/// Renders the procedural Cosmic Glass VPN shield-and-orbit icon RGBA buffer matching `theme`.
pub fn render_theme_rgba(theme: &str, size: u32) -> Vec<u8> {
    let s = size as usize;
    let mut rgba = vec![0u8; s * s * 4];
    let inv = 1.0 / (s as f32);
    let themed_colors = themes::theme(theme).map(|t| {
        (
            rgb_f(t.background),
            rgb_f(t.accent),
            rgb_f(t.secondary),
        )
    });

    for y in 0..s {
        let fy = (y as f32 + 0.5) * inv;
        let py = fy - 0.5;
        for x in 0..s {
            let fx = (x as f32 + 0.5) * inv;
            let px = fx - 0.5;

            // Squircle backdrop SDF
            let qx = px.abs() / 0.43;
            let qy = py.abs() / 0.43;
            let squircle = (qx.powi(4) + qy.powi(4)).powf(0.25);
            let sdf = (squircle - 1.0) * 0.43;
            let aa = (1.6 * inv).max(0.014);
            let shape_alpha = ((-sdf + aa * 0.5) / aa).clamp(0.0, 1.0);
            if shape_alpha <= 0.0 {
                continue;
            }

            let t = (fx * 0.6 + fy * 0.4).clamp(0.0, 1.0);
            let border_mix = smoothstep(-0.042, -0.004, sdf);

            let (mut r, mut g, mut b) = match themed_colors {
                Some((background, accent, _)) => {
                    let base = lerp_rgb(background, accent, t * 0.18);
                    lerp_rgb(base, accent, border_mix * 0.55)
                }
                None => {
                    let base = lerp_rgb((11.0, 16.0, 38.0), (36.0, 20.0, 68.0), t);
                    lerp_rgb(base, (56.0, 189.0, 248.0), border_mix * 0.55)
                }
            };

            let (c1, c2) = match themed_colors {
                Some((_, accent, secondary)) => (accent, secondary),
                None => ((83.0, 225.0, 255.0), (180.0, 151.0, 255.0)),
            };

            let (fg_rgb, fg_alpha) = draw_vpn_shield_emblem(px, py, inv, c1, c2);
            if fg_alpha > 0.0 {
                (r, g, b) = lerp_rgb((r, g, b), fg_rgb, fg_alpha);
            }

            let idx = (y * s + x) * 4;
            rgba[idx] = r.clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = g.clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = b.clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = (shape_alpha * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }

    rgba
}

fn rgb_f(c: Rgb) -> (f32, f32, f32) {
    (f32::from(c.0), f32::from(c.1), f32::from(c.2))
}

/// Builds a 64x64 `tao::window::Icon` matching `theme`.
pub fn build_tao_icon(theme: &str) -> anyhow::Result<Icon> {
    let size = 64u32;
    let rgba = render_theme_rgba(theme, size);
    Ok(Icon::from_rgba(rgba, size, size)?)
}

/// Builds an isolated Win32 HICON handle (`DestroyIcon` owned by caller).
#[cfg(target_os = "windows")]
pub fn build_win32_hicon(
    theme: &str,
    size: u32,
) -> Option<windows_sys::Win32::UI::WindowsAndMessaging::HICON> {
    let dib = build_ico_dib_bytes(theme, size);
    // SAFETY: `dib` contains a valid 32-bpp DIB header + XOR/AND masks for `CreateIconFromResourceEx`.
    unsafe {
        let hicon = windows_sys::Win32::UI::WindowsAndMessaging::CreateIconFromResourceEx(
            dib.as_ptr(),
            dib.len() as u32,
            1,
            0x0003_0000,
            size as i32,
            size as i32,
            0,
        );
        if hicon.is_null() {
            None
        } else {
            Some(hicon)
        }
    }
}

fn build_ico_dib_bytes(theme: &str, size: u32) -> Vec<u8> {
    let rgba = render_theme_rgba(theme, size);
    let s = size as usize;
    let and_row_bytes = s.div_ceil(32) * 4;
    let xor_bytes = s * s * 4;
    let and_bytes = and_row_bytes * s;
    let mut dib = Vec::with_capacity(40 + xor_bytes + and_bytes);

    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&(size as i32).to_le_bytes());
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&32u16.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&(xor_bytes as u32).to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());

    for y in (0..s).rev() {
        for x in 0..s {
            let idx = (y * s + x) * 4;
            dib.push(rgba[idx + 2]);
            dib.push(rgba[idx + 1]);
            dib.push(rgba[idx]);
            dib.push(rgba[idx + 3]);
        }
    }

    dib.resize(dib.len() + and_bytes, 0u8);
    dib
}

type RgbF = (f32, f32, f32);

fn lerp_rgb(a: RgbF, b: RgbF, t: f32) -> RgbF {
    let u = t.clamp(0.0, 1.0);
    (
        a.0 + (b.0 - a.0) * u,
        a.1 + (b.1 - a.1) * u,
        a.2 + (b.2 - a.2) * u,
    )
}

fn smoothstep(edge0: f32, edge1: f32, x: f32) -> f32 {
    let t = ((x - edge0) / (edge1 - edge0)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn aa_mask(dist: f32, inv: f32) -> f32 {
    let aa = (1.6 * inv).max(0.015);
    ((aa - dist) / (2.0 * aa)).clamp(0.0, 1.0)
}

fn seg_dist(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let denom = vx * vx + vy * vy;
    let h = if denom > 1e-6 {
        ((wx * vx + wy * vy) / denom).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dx = wx - vx * h;
    let dy = wy - vy * h;
    (dx * dx + dy * dy).sqrt()
}

fn draw_vpn_shield_emblem(px: f32, py: f32, inv: f32, c1: RgbF, c2: RgbF) -> (RgbF, f32) {
    let r = (px * px + py * py).sqrt();
    let glow = (-r * 4.5).exp() * 0.28;

    // Outer orbital ring around shield
    let angle = -0.45f32;
    let (sa, ca) = angle.sin_cos();
    let rx = px * ca - py * sa;
    let ry = px * sa + py * ca;
    let ell = ((rx / 0.34).powi(2) + (ry / 0.14).powi(2)).sqrt();
    let ring = aa_mask(((ell - 1.0).abs() * 0.14) - 0.013, inv) * 0.80;

    // Stylized geometric shield outline (pentagon/crest)
    let pts = [
        (0.0_f32, -0.23_f32),
        (0.19, -0.15),
        (0.17, 0.06),
        (0.0, 0.24),
        (-0.17, 0.06),
        (-0.19, -0.15),
    ];
    let mut edge_dist = 1.0f32;
    for i in 0..pts.len() {
        let a = pts[i];
        let b = pts[(i + 1) % pts.len()];
        edge_dist = edge_dist.min(seg_dist(px, py, a.0, a.1, b.0, b.1));
    }
    let shield_stroke = aa_mask(edge_dist - 0.022, inv);

    // Inner Aether pulse dot / core
    let core = aa_mask(r - 0.055, inv);

    let alpha = (glow + ring + shield_stroke + core).clamp(0.0, 1.0);
    let color = lerp_rgb(c1, c2, (px + 0.3) * 1.4);
    let bright = lerp_rgb(color, (255.0, 255.0, 255.0), (core * 0.8 + shield_stroke * 0.35).clamp(0.0, 1.0));
    (bright, alpha)
}
