export default function Page() {
  return (
    <main style={{ fontFamily: "monospace", padding: 24 }}>
      <h1>dev3000 proc leak PoC</h1>
      <p>Fetch <code>/api/proc</code> while the hosted dev3000 agent process is running.</p>
    </main>
  )
}
