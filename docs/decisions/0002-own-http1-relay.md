# 2. Pass HTTP/1 on with a relay of our own

Status: accepted

## Context

A HTTP library reads a request into its own form and writes it again. Header names change case and order, white space and chunk borders are lost, trailers are often dropped. The three free tools we tried all do some of this. For someone who looks for a difference between two clients the tool then hides or makes the difference.

## Decision

HTTP/1 is read by a small parser of our own that knows where a head and a body end and what is in them, and that passes the bytes on as they came. Only a message that a rule changes is written anew, and there the lines that were not changed stay as they are. HTTP/2 uses the `h2` library on both sides.

## Consequences

Reading HTTP/1 is our own risk: the parser refuses what two readers could read differently (two different lengths, white space before the colon, a transfer coding of a request that does not end in chunks) and is tested with property tests. In HTTP/2 the fields, their order per name, the bodies and the trailers are the same, and the division into frames is not.
