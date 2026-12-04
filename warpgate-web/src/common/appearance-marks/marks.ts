// Appearance marks (fork addition): the fixed lists of colours and icons.
//
// The server accepts only these names. The UI checks them again before a name
// becomes a class or an icon, so an unknown value renders as "no mark".

import {
    faBell,
    faBolt,
    faBook,
    faBox,
    faBug,
    faBuilding,
    faCloud,
    faCode,
    faCube,
    faCubes,
    faDatabase,
    faDesktop,
    faEnvelope,
    faFingerprint,
    faFire,
    faFlag,
    faFlask,
    faFolder,
    faGear,
    faGlobe,
    faHardDrive,
    faHouse,
    faIndustry,
    faKey,
    faLaptop,
    faLeaf,
    faLock,
    faMicrochip,
    faMobileScreen,
    faMoon,
    faNetworkWired,
    faRobot,
    faRocket,
    faServer,
    faShieldHalved,
    faSnowflake,
    faStar,
    faSun,
    faTerminal,
    faToolbox,
    faTree,
    faUser,
    faUserGear,
    faUserSecret,
    faUserShield,
    faUsers,
    faUserTie,
    faWrench,
    type IconDefinition,
} from '@fortawesome/free-solid-svg-icons'
import type { MarkColor, MarkIcon } from 'gateway/lib/api'
import { currentThemeFile } from 'theme'

import './marks.css'

// Picks the light or dark values in marks.css
currentThemeFile.subscribe(name => {
    document.documentElement.dataset.wgMarkTheme = name
})

export type { MarkColor, MarkIcon }

export interface Mark {
    color?: MarkColor | null
    icon?: MarkIcon | null
}

// In palette order. `satisfies` keeps the lists equal to the server's.
const COLOR_LABELS = {
    red: 'Red',
    orange: 'Orange',
    yellow: 'Yellow',
    green: 'Green',
    teal: 'Teal',
    blue: 'Blue',
    indigo: 'Indigo',
    purple: 'Purple',
    pink: 'Pink',
    gray: 'Gray',
} as const satisfies Record<MarkColor, string>

const ICONS = {
    user: ['User', faUser],
    'user-tie': ['User in a tie', faUserTie],
    'user-shield': ['User with a shield', faUserShield],
    'user-gear': ['User with a gear', faUserGear],
    'user-secret': ['Masked user', faUserSecret],
    users: ['Group', faUsers],
    robot: ['Robot', faRobot],
    server: ['Server', faServer],
    database: ['Database', faDatabase],
    'hard-drive': ['Disk', faHardDrive],
    desktop: ['Desktop', faDesktop],
    laptop: ['Laptop', faLaptop],
    'mobile-screen': ['Phone', faMobileScreen],
    microchip: ['Chip', faMicrochip],
    'network-wired': ['Network', faNetworkWired],
    cloud: ['Cloud', faCloud],
    globe: ['Globe', faGlobe],
    terminal: ['Terminal', faTerminal],
    code: ['Code', faCode],
    box: ['Box', faBox],
    cube: ['Cube', faCube],
    cubes: ['Cubes', faCubes],
    key: ['Key', faKey],
    lock: ['Lock', faLock],
    'shield-halved': ['Shield', faShieldHalved],
    fingerprint: ['Fingerprint', faFingerprint],
    house: ['House', faHouse],
    building: ['Building', faBuilding],
    industry: ['Factory', faIndustry],
    flask: ['Flask', faFlask],
    star: ['Star', faStar],
    flag: ['Flag', faFlag],
    bolt: ['Bolt', faBolt],
    fire: ['Fire', faFire],
    leaf: ['Leaf', faLeaf],
    rocket: ['Rocket', faRocket],
    bug: ['Bug', faBug],
    gear: ['Gear', faGear],
    wrench: ['Wrench', faWrench],
    toolbox: ['Toolbox', faToolbox],
    book: ['Book', faBook],
    folder: ['Folder', faFolder],
    envelope: ['Envelope', faEnvelope],
    bell: ['Bell', faBell],
    moon: ['Moon', faMoon],
    sun: ['Sun', faSun],
    snowflake: ['Snowflake', faSnowflake],
    tree: ['Tree', faTree],
} as const satisfies Record<MarkIcon, readonly [string, IconDefinition]>

export const MARK_COLORS = Object.keys(COLOR_LABELS) as MarkColor[]
export const MARK_ICONS = Object.keys(ICONS) as MarkIcon[]

function isColor(value: unknown): value is MarkColor {
    return typeof value === 'string' && Object.hasOwn(COLOR_LABELS, value)
}

function isIcon(value: unknown): value is MarkIcon {
    return typeof value === 'string' && Object.hasOwn(ICONS, value)
}

/** The CSS class for a colour, or undefined for anything not in the palette */
export function colorClass(value: unknown): string | undefined {
    return isColor(value) ? `wg-mark-c-${value}` : undefined
}

/** The colour's name in the UI language */
export function colorLabel(value: MarkColor): string {
    return __t(COLOR_LABELS[value])
}

export function iconDefinition(value: unknown): IconDefinition | undefined {
    return isIcon(value) ? ICONS[value][1] : undefined
}

/** The icon's name in the UI language */
export function iconLabel(value: MarkIcon): string {
    return __t(ICONS[value][0])
}

/** Keeps only known names; `undefined` when nothing is left */
export function cleanMark(mark: Mark | null | undefined): Mark | undefined {
    const color = isColor(mark?.color) ? mark.color : undefined
    const icon = isIcon(mark?.icon) ? mark.icon : undefined
    return color || icon ? { color, icon } : undefined
}

/** Classes that tint a badge in the mark's colour; empty without a colour */
export function tintClasses(mark: Mark | null | undefined): string {
    const color = colorClass(cleanMark(mark)?.color)
    return color ? `wg-tinted ${color}` : ''
}

/** Classes for an element that belongs to a coloured object; empty without
 * a colour. For components that take a `class`; elements use `applyRegion`. */
export function regionClasses(mark: Mark | null | undefined): string {
    const color = colorClass(cleanMark(mark)?.color)
    return color ? `wg-region ${color}` : ''
}

const REGION_CLASSES = ['wg-region', ...MARK_COLORS.map(c => `wg-mark-c-${c}`)]

/** Marks an element as belonging to a coloured object (edge strip, light
 * wash), or removes that again. Leaves every other class alone. */
export function applyRegion(
    node: HTMLElement,
    mark: Mark | null | undefined,
): void {
    node.classList.remove(...REGION_CLASSES)
    const color = colorClass(cleanMark(mark)?.color)
    if (color) {
        node.classList.add('wg-region', color)
    }
}
