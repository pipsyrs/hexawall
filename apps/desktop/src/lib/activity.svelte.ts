/** Requests that wait for an answer, shown as the moving bar at the top. */
class Activity {
  count = $state(0);

  async track<T>(request: Promise<T>): Promise<T> {
    this.count += 1;
    try {
      return await request;
    } finally {
      this.count -= 1;
    }
  }
}

export const activity = new Activity();
