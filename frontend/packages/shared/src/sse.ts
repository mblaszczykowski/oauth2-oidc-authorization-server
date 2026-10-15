export interface ServerEvent {
  event: string
  data: string
}
export class SseParser {
  private buffer = ''
  push(chunk: string): ServerEvent[] {
    this.buffer += chunk
    const events: ServerEvent[] = []
    // Keep CRLF intact across network chunks; parse complete event blocks only.
    let match: RegExpExecArray | null
    while ((match = /\r?\n\r?\n/.exec(this.buffer))) {
      if (match.index > 1048576) throw new Error('SSE event exceeds the size limit')
      const block = this.buffer.slice(0, match.index)
      this.buffer = this.buffer.slice(match.index + match[0].length)
      let event = 'message'
      const data: string[] = []
      for (const line of block.split(/\r?\n/)) {
        if (line.startsWith('event:')) event = line.slice(6).replace(/^ /, '')
        if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''))
      }
      if (data.length) events.push({ event, data: data.join('\n') })
    }
    if (this.buffer.length > 1048576) throw new Error('SSE event exceeds the size limit')
    return events
  }
}
