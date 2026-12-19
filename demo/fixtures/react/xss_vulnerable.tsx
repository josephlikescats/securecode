// DEMO SOURCE ONLY: scan this file; do not run it.
export function Preview(props: { body: string }) {
  return <section dangerouslySetInnerHTML={{ __html: props.body }} />;
}
