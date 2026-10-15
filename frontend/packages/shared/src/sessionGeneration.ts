// Every login/logout invalidates results from older asynchronous session operations.
export class SessionGeneration {
  private value = 0
  current(): number {
    return this.value
  }
  invalidate(): number {
    return ++this.value
  }
  isCurrent(value: number): boolean {
    return value === this.value
  }
}
