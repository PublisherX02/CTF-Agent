//! The characters, drawn pixel by pixel. One letter is one pixel; two pixel rows fit in one
//! text row using half blocks. All are original drawings made for this program.

use crate::stage::Scene;

pub const WIDTH: usize = 16;
pub const HEIGHT: usize = 16;

pub struct Character {
    pub name: &'static str,
    pub title: &'static str,
    art: [&'static str; HEIGHT],
    /// Where the eyes are (row), for blinking.
    eyes: usize,
    /// Where the mouth is (row), for talking.
    mouth: usize,
    pub hello: &'static str,
}

/// The colour of a letter, or `None` for empty.
pub fn colour(c: char) -> Option<(u8, u8, u8)> {
    Some(match c {
        'k' => (24, 20, 37),
        'w' => (244, 244, 244),
        'c' => (65, 201, 226),
        'b' => (41, 108, 176),
        'g' => (112, 119, 138),
        'd' => (66, 72, 92),
        'y' => (255, 205, 86),
        'o' => (232, 134, 50),
        'n' => (140, 86, 52),
        't' => (198, 152, 104),
        'r' => (222, 78, 92),
        'm' => (196, 98, 214),
        'p' => (124, 80, 190),
        'e' => (96, 196, 108),
        'f' => (44, 124, 76),
        's' => (232, 180, 160),
        _ => return None,
    })
}

const BIT: Character = Character {
    name: "Bit",
    title: "your guide",
    art: [
        ".......yy.......",
        ".......gg.......",
        "...cccccccccc...",
        "..cbbbbbbbbbbc..",
        "..cbwwbbbbwwbc..",
        "..cbwkbbbbkwbc..",
        "..cbbbbbbbbbbc..",
        "..cbbbkkkkbbbc..",
        "...cccccccccc...",
        "......gggg......",
        "..cccccccccccc..",
        ".cc.cwwwwwwc.cc.",
        ".gg.cwyrewwc.gg.",
        "....cccccccc....",
        ".....cc..cc.....",
        "....ddd..ddd....",
    ],
    eyes: 5,
    mouth: 7,
    hello: "Hi! I am Bit. Pick something with the arrows, a number, or a click.",
};

const CIPHER: Character = Character {
    name: "Cipher",
    title: "keeper of codes",
    art: [
        "..pp........pp..",
        "..ppp......ppp..",
        "...pppppppppp...",
        "..pmmmmppmmmmp..",
        "..mwwwwmmwwwwm..",
        "..mwkkwmmwkkwm..",
        "..mwwwwyywwwwm..",
        "..pmmmmyymmmmp..",
        ".pp.pttttttp.pp.",
        ".ppptnttttntppp.",
        ".ppptttnnttttpp.",
        ".ppptnttttntppp.",
        "..pptttnnttttp..",
        "...pttttttttp...",
        ".....yy..yy.....",
        "....yyy..yyy....",
    ],
    eyes: 5,
    mouth: 7,
    hello: "Hoo! Secrets are just puzzles wearing hats. What shall we unpick?",
};

const COG: Character = Character {
    name: "Cog",
    title: "takes programs apart",
    art: [
        "....dd....dd....",
        "....gg....gg....",
        "..oooooooooooo..",
        ".oooooooooooooo.",
        ".ookwwkookwwkoo.",
        ".ookwkkookkwkoo.",
        ".oooooooooooooo.",
        "..ooookwkwkooo..",
        "...oooooooooo...",
        ".gg.nnnnnnnn.gg.",
        "gdg.noyyyyon.gdg",
        "g.g.noygdyon.g.g",
        "....noyyyyon....",
        "....nnnnnnnn....",
        "....dd....dd....",
        "...ddd....ddd...",
    ],
    eyes: 5,
    mouth: 7,
    hello: "Clank! Every program is just steps. Let us walk them backwards.",
};

const SCOUT: Character = Character {
    name: "Scout",
    title: "follows the tracks",
    art: [
        "....nnnnnnnn....",
        "...nnnnnnnnnn...",
        ".nnnnyyyyyynnnn.",
        "..tt.tttttt.tt..",
        "..tttttttttttt..",
        "..ttkwttttwktt..",
        "..tttttsstttt...",
        "..wwtttkkttwww..",
        "...ttttttttttt..",
        "....ffeeeeff....",
        "...fffeeeefffcc.",
        "..ff.feeeef.cwwc",
        "..tt.ffffff.cwwc",
        ".....ff..ff..cc.",
        ".....ff..ff.n...",
        "....nnn..nnn....",
    ],
    eyes: 5,
    mouth: 7,
    hello: "Scout here. Files remember what happened to them. Let us look closely.",
};

const PIX: Character = Character {
    name: "Pix",
    title: "sees the hidden",
    art: [
        "......eeee......",
        "....eeeeeeee....",
        "...eeeeeeeeee...",
        "..eeeeeeeeeeee..",
        "..ewweeeeeewwe..",
        "..ewkeeeeeewke..",
        "..eeeeeeeeeeee..",
        "..eeeekkkkeeee..",
        ".eeeeeeeeeeeeee.",
        ".eeeeeeeeeeeeee.",
        "ee.eeeeeeeeee.ee",
        "...eeeeeeeeee...",
        "..eeeeeeeeeeee..",
        "..eeeeeeeeeeee..",
        "..ee.eee.eee.e..",
        "..e...e...e.....",
    ],
    eyes: 5,
    mouth: 7,
    hello: "Boo! Not scary, just see-through. So is most hidden data, if you know where to look.",
};

const SAGE: Character = Character {
    name: "Sage",
    title: "your practice coach",
    art: [
        "......pppp......",
        ".....pppppp.....",
        "....ppyppppp....",
        "...pppppppppp...",
        ".pppppppppppppp.",
        "...sssssssss....",
        "...skwssskws....",
        "...sssssssss....",
        "..wwwwkkwwwww...",
        "..wwwwwwwwwww...",
        ".bbwwwwwwwwwbb.n",
        "bbbbwwwwwwwbbbbn",
        "ss.bbwwwwwbb.ssn",
        "...bbbwwwbbb...n",
        "...bbbbbbbbb...n",
        "..nnn.....nnn..n",
    ],
    eyes: 6,
    mouth: 8,
    hello: "Practice time. Read, try, look at what comes back. I am right here.",
};

pub fn of(scene: Scene) -> &'static Character {
    match scene {
        Scene::Home => &BIT,
        Scene::Crypto => &CIPHER,
        Scene::Reverse => &COG,
        Scene::Forensics => &SCOUT,
        Scene::Hidden => &PIX,
        Scene::Practice => &SAGE,
    }
}

impl Character {
    /// The picture at this moment: eyes closed when blinking, mouth open while talking.
    pub fn frame(&self, blink: bool, talk: bool) -> Vec<Vec<char>> {
        let mut art: Vec<Vec<char>> = self.art.iter().map(|r| r.chars().collect()).collect();
        if blink {
            // The colour beside the eyes covers them.
            let skin = art[self.eyes][3];
            for c in art[self.eyes].iter_mut() {
                if matches!(*c, 'k' | 'w') {
                    *c = skin;
                }
            }
        }
        if talk {
            let below = self.mouth + 1;
            for pixel in &mut art[below][7..9] {
                if *pixel != '.' {
                    *pixel = 'k';
                }
            }
        }
        art
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_character_is_a_full_grid_of_known_colours() {
        for scene in [
            Scene::Home,
            Scene::Crypto,
            Scene::Reverse,
            Scene::Forensics,
            Scene::Hidden,
            Scene::Practice,
        ] {
            let c = of(scene);
            for (i, row) in c.art.iter().enumerate() {
                assert_eq!(row.chars().count(), WIDTH, "{} row {i}", c.name);
                for p in row.chars() {
                    assert!(p == '.' || colour(p).is_some(), "{} uses '{p}'", c.name);
                }
            }
            assert_ne!(
                c.frame(true, false),
                c.frame(false, false),
                "{} blinks",
                c.name
            );
            assert_ne!(
                c.frame(false, true),
                c.frame(false, false),
                "{} talks",
                c.name
            );
        }
    }
}
