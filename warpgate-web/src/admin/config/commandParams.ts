// What each parameter of a registered command accepts, in words, for the
// command page. Display only: the server checks every definition and every
// request. A line or type this does not know is shown as written.

function describeType(name: string, type: string): string | undefined {
    const space = type.indexOf(' ')
    const kind = space < 0 ? type : type.slice(0, space)
    const rest = space < 0 ? undefined : type.slice(space + 1).trim()
    if (rest === undefined) {
        switch (kind) {
            case 'unit':
                return __t(`${name}: a systemd unit name`)
            case 'service':
                return __t(`${name}: a systemd service, NAME.service`)
            case 'package':
                return __t(`${name}: a Debian package name`)
            case 'container':
                return __t(`${name}: a container name`)
        }
        return undefined
    }
    if (!rest) {
        return undefined
    }
    const list = rest.split(',').join(__t(', '))
    switch (kind) {
        case 'enum':
            return __t(`${name}: one of ${list}`)
        case 'integer': {
            const [min, max, ...more] = rest.split('-')
            return min && max && !more.length
                ? __t(`${name}: an integer from ${min} to ${max}`)
                : undefined
        }
        case 'path':
            return __t(`${name}: a path under ${list}`)
        case 'duration':
            return __t(`${name}: a duration up to ${rest}`)
    }
    return undefined
}

// One line per parameter
export function describeParams(params: string): string[] {
    return params
        .split('\n')
        .map(line => line.trim())
        .filter(line => line.length > 0)
        .map(line => {
            const eq = line.indexOf('=')
            const name = eq < 0 ? '' : line.slice(0, eq).trim()
            const rule = name
                ? describeType(name, line.slice(eq + 1).trim())
                : undefined
            return rule ?? line
        })
}
