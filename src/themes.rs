pub(crate) type Rgb = (u8, u8, u8);

pub(crate) struct Theme {
    pub background: Rgb,
    pub accent: Rgb,
    pub secondary: Rgb,
    pub dark: bool,
    pub artwork: Option<&'static [u8]>,
}

pub(crate) fn theme(id: &str) -> Option<Theme> {
    let (background, accent, secondary, dark, artwork): (_, _, _, _, Option<&[u8]>) = match id {
        "aurora_drift" => (
            (7, 21, 36),
            (80, 221, 241),
            (181, 156, 242),
            true,
            Some(include_bytes!("../ui/theme-art/aurora_drift.webp")),
        ),
        "copper_circuit" => (
            (23, 20, 16),
            (255, 178, 107),
            (155, 205, 185),
            true,
            Some(include_bytes!("../ui/theme-art/copper_circuit.webp")),
        ),
        "glacier_glass" => ((234, 242, 251), (18, 91, 183), (100, 72, 173), false, None),
        "yuki_matsuri" => (
            (20, 22, 38),
            (241, 162, 170),
            (140, 207, 243),
            true,
            Some(include_bytes!("../ui/theme-art/yuki_matsuri.webp")),
        ),
        "midnight_respawn" => (
            (17, 16, 42),
            (98, 240, 184),
            (255, 141, 167),
            true,
            Some(include_bytes!("../ui/theme-art/midnight_respawn.webp")),
        ),
        "phantom_district" => (
            (23, 16, 29),
            (194, 239, 69),
            (245, 118, 192),
            true,
            Some(include_bytes!("../ui/theme-art/phantom_district.webp")),
        ),
        "orbital_relay" => (
            (8, 21, 32),
            (255, 174, 96),
            (112, 202, 247),
            true,
            Some(include_bytes!("../ui/theme-art/orbital_relay.webp")),
        ),
        "emberkeep" => (
            (24, 23, 21),
            (255, 167, 123),
            (209, 180, 154),
            true,
            Some(include_bytes!("../ui/theme-art/emberkeep.webp")),
        ),
        "foxfire_grove" => (
            (10, 30, 29),
            (134, 227, 203),
            (197, 170, 240),
            true,
            Some(include_bytes!("../ui/theme-art/foxfire_grove.webp")),
        ),
        "sakura_ink" => (
            (248, 239, 232),
            (152, 54, 84),
            (129, 91, 115),
            false,
            Some(include_bytes!("../ui/theme-art/sakura_ink.webp")),
        ),
        "graphite_studio" => ((27, 30, 33), (167, 214, 177), (164, 195, 210), true, None),
        "manga_noir" => (
            (248, 241, 223),
            (164, 37, 24),
            (48, 41, 34),
            false,
            Some(include_bytes!("../ui/theme-art/manga_noir.webp")),
        ),
        "abyssal_sonar" => (
            (4, 17, 24),
            (85, 239, 233),
            (181, 209, 230),
            true,
            Some(include_bytes!("../ui/theme-art/abyssal_sonar.webp")),
        ),
        "night_train" => (
            (26, 17, 16),
            (255, 187, 117),
            (161, 200, 220),
            true,
            Some(include_bytes!("../ui/theme-art/night_train.webp")),
        ),
        _ => return None,
    };
    Some(Theme {
        background,
        accent,
        secondary,
        dark,
        artwork,
    })
}
