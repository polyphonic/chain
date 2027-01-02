# Chain design guide

Version 1.1.1 · 2 January 2027

Chain’s identity is a single Cuban link in gold or silver. Most of the interface is neutral, with familiar controls and enough contrast to read passwords and account details clearly.

## Identity

Two matching raised faces sit over recessed connections. Each raised face has a short side and a longer side; the opposite face is the same shape rotated 180°. Short outer corner cuts, straight sides and an open center define the outline. The monochrome mark keeps four filled panels with narrow lanes between them.

The flat brand mark fits beside text and in navigation. The polished product icon gives app icons and social profiles the depth of real jewelry.

| Version                 | Use                                       | Minimum size |
| ----------------------- | ----------------------------------------- | ------------ |
| Polished gold or silver | App icons, social profiles, brand artwork | 96 px        |
| Flat gold or silver     | Navigation and illustrations              | 24 px        |
| Monochrome              | Small icons and one-color output          | 16 px        |

Clear space is at least one quarter of the mark’s width on every side. Social avatars fill 55 to 60% of a square canvas, leaving roughly 20 to 22% margin per side. The centered artwork fits circular crops. Both metal avatars come as 1280 px originals and enlarged 4096 px exports. SVG avatars scale to any resolution.

The wordmark is Chain, in title case and medium weight. Supplied lockups preserve its spacing. The link stays upright and keeps its proportions, open center and internal lanes.

## Veil banners

Use the gold avatar alongside Veil. The banner keeps the link out of the artwork. Nine gold dots sit behind fluted glass, one for each letter in “passwords”. The five letters of the Geist Medium wordmark stay visible.

Choose the matching PNG in `assets/banners/veil/`. Keep the row centered when cropping. The YouTube banner fits the central mobile crop. The Apple Business file illustrates the Maps and Wallet crops only. [Apple’s photo standards](https://support.apple.com/guide/business/photo-and-text-standards-and-guidelines-abcbbe8862ec/web) exclude added text and graphics.

## Metal and light

Polished gold belongs to the logo and occasional onboarding artwork. Focus rings and selected states use a flat accent. Buttons, navigation backgrounds and body text have neutral finishes.

The gold finish uses pale yellow highlights, a broad light above and left, and darker reflections inside the recesses. Silver has the same lighting in a neutral metal. Reflections follow the link’s surfaces as it turns. Broad filed faces stay flat; small rounded edges catch the light where raised and recessed faces meet.

The polished PNG is artwork. The interactive model is a separate 3D interpretation of the link, so its reflections and edges differ from the still image.

## Color

Use **18K** and **999** as the complete theme names everywhere, including controls, accessible labels, screenshots and release notes. Keep the K uppercase and never add a metal name.

Both themes support light and dark appearances. The theme changes the logo and accent colors. Status colors stay the same. New installations start with 18K. Existing installations keep their saved preferences.

| Role                | Dark    | Light   |
| ------------------- | ------- | ------- |
| Canvas              | #08090B | #FAFAFA |
| Surface             | #151619 | #FFFFFF |
| Text                | #E7E9ED | #17181B |
| Secondary text      | #9DA3AD | #60656E |
| 18K accent          | #E5C45B | #735819 |
| 999 accent          | #C3C8D0 | #505864 |
| Success             | #83CEAA | #236746 |
| Error / destructive | #FF8F8F | #B32636 |
| Warning             | #F2BC79 | #865018 |
| Information         | #93B8FF | #2358A9 |

Red indicates an error or destructive action. Green confirms success, amber calls for attention and blue accompanies information. Status messages include an icon and a label. Never use the theme accent to indicate credential safety.

Ordinary text targets at least 4.5:1 contrast. Large text and essential control boundaries target at least 3:1. Input outlines use a stronger border than decorative separators. These targets follow [WCAG 2.2 text contrast](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html) and [non-text contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html).

The [contrast report](contrast.json) contains calculated color pairs for both themes and appearances. These measurements cover the palette, not a full accessibility audit. System contrast settings take precedence over brand colors.

## Typography

The web typefaces are Geist Sans and Geist Mono. Mono is for passwords, code and identifiers, with ligatures disabled. Native apps use the system font; terminals use the chosen terminal font.

| Role    | Web size / line height                           | Weight |
| ------- | ------------------------------------------------ | ------ |
| Display | 64 px / 1.05, reducing to 40 px on small screens | 500    |
| Section | 32 px / 1.2                                      | 500    |
| Body    | 16 px / 1.6                                      | 400    |
| Label   | 14 px / 1.4                                      | 500    |
| Caption | 12 px / 1.6                                      | 400    |

Revealed passwords remain readable in full, without added spaces or lookalike characters. Dynamic Type and system text scaling take precedence over fixed sizes.

## Controls and motion

Primary buttons use a neutral fill. Secondary buttons have an outline; destructive actions use red. Labels name the action: “Copy password,” “Save changes” or “Delete item.” Keyboard focus has a solid ring in the selected theme’s accent color.

Spacing follows a 4 px base, with steps of 8, 12, 16, 24, 32, 48 and 64 px. Web controls have a 6 px radius, surfaces 12 px and dialogs 16 px. Native controls retain their platform shapes.

Feedback takes about 120 ms, transitions 180 ms and dialogs 220 ms. Reduced Motion removes nonessential animation. The logo starts as a still image and moves only when requested. Its 3D view supports dragging and arrow keys, with Reset and Still image controls.

Web controls follow the keyboard and accessibility patterns in the [W3C WAI-ARIA Authoring Practices Guide](https://www.w3.org/WAI/ARIA/apg/patterns/).

## Icons

The icon set uses a 24 px grid and a 1.5 px stroke. Symbols match the surrounding text weight. Unfamiliar symbols have visible labels; icon-only controls have accessible names.

Native navigation, sharing and destructive actions use platform symbols. Chain icons identify vaults and item types. Gold or silver artwork can accompany a vault identity or onboarding screen. Toolbars and tabs remain monochrome, with template assets for increased contrast.

## Native apps and terminal

| Platform | Layout and controls                                                                                     | Chain identity                                                                         |
| -------- | ------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| iOS      | Native navigation, sheets, authentication and Dynamic Type; Chain touch targets are at least 44 × 44 pt | Flat accent tint and original-color brand art; template symbols for increased contrast |
| macOS    | Native sidebars, toolbars, menus, shortcuts and window controls                                         | Accent selection and monochrome item symbols                                           |
| Windows  | WinUI navigation and dialogs, Segoe UI Variable and standard keyboard behavior                          | Theme accent in normal mode; system colors in contrast themes                          |
| Linux    | Host GTK or Qt conventions, desktop fonts, scaling and dialogs                                          | Scalable symbolic assets and the desktop’s color preferences                           |
| Terminal | Terminal font, keyboard controls and available colors                                                   | 18K or 999 focus; bold text and reverse-video selection in monochrome                  |

Apple’s [Human Interface Guidelines](https://developer.apple.com/design/human-interface-guidelines/accessibility) covers system text sizing and accessibility preferences. [Microsoft Fluent](https://fluent2.microsoft.design/accessibility) covers focus and keyboard navigation. [GNOME HIG](https://developer.gnome.org/hig/guidelines/accessibility.html) covers accessible names and desktop controls.

The terminal uses #E5C45B for 18K. For 999, it uses #C3C8D0 on dark surfaces and #505864 on light ones. Suggested ANSI-256 values are 185 and 251. Limited-color terminals use bright yellow or bright white, whose actual shades depend on the terminal palette. Red errors and green success messages retain their meaning when color is available.

These are design specifications. Feature availability varies by application.

## Product language

Messages name the result and give a recovery step when something fails. Examples:

| Message                            | Detail                                                                 |
| ---------------------------------- | ---------------------------------------------------------------------- |
| “Password copied.”                 | A clipboard countdown appears only when automatic clearing is active.  |
| “Couldn’t unlock. Try again.”      | Recovery guidance does not expose sensitive information.               |
| “Delete ‘Example account’?”        | The confirmation names the item and consequence, with a cancel action. |
| “Import complete. 12 items added.” | Counts reflect the result; skipped items are reported separately.      |

Security claims describe what Chain can verify. Absolute promises such as “unhackable” and “military-grade” have no place in the product. Examples in this guide use fictional data.

## Downloads

The kit includes SVG marks and lockups, Gold and Silver PNG avatars, UI icons, fonts, color tokens and GLB models. [Release notes](CHANGELOG.md) record changes by version. Font and software licenses are listed in [THIRD-PARTY.md](THIRD-PARTY.md).
