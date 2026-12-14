// The source TAP gateway is the only possible answer. Never disclose a
// worker address or forward a query to a recursive or host resolver.
pub(super) fn reply(query: &[u8], visible: Option<&str>) -> Option<Vec<u8>> {
    answer(query, |fqdn| {
        visible
            .filter(|service| fqdn.eq_ignore_ascii_case(&format!("{service}.svc.cells.internal")))
            .map(|_| super::GATEWAY)
    })
}

/// Parse one question and return only the address visible at this attachment.
pub(crate) fn answer(
    query: &[u8],
    resolve: impl FnOnce(&str) -> Option<std::net::Ipv4Addr>,
) -> Option<Vec<u8>> {
    if !(17..=512).contains(&query.len())
        || query[2] & !1 != 0
        || query[3] & !0x20 != 0
        || query[4..11] != [0, 1, 0, 0, 0, 0, 0]
        || query[11] > 1
    {
        return None;
    }
    let mut offset = 12;
    let mut labels = Vec::new();
    loop {
        let len = *query.get(offset)? as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        // No pointers or extended labels.
        if len > 63 {
            return None;
        }
        let label = query.get(offset..offset + len)?;
        if !label
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        {
            return None;
        }
        labels.push(label);
        offset += len;
    }
    if offset > 267 {
        return None;
    }
    let end = offset + 4;
    let [hi, lo, 0, 1] = *query.get(offset..end)? else {
        return None;
    };
    let extra = &query[end..];
    if query[11] == 1 {
        // One EDNS0 OPT, no extensions echoed. Reject broken outer framing.
        if extra.len() < 11
            || extra[..3] != [0, 0, 41]
            || extra[5..7] != [0, 0]
            || usize::from(u16::from_be_bytes([extra[9], extra[10]])) != extra.len() - 11
        {
            return None;
        }
    } else if !extra.is_empty() {
        return None;
    }
    // The parser accepts ASCII labels only. Keep the exact four-label boundary.
    let name = labels.join(&b'.');
    let address = if labels.len() == 4 {
        resolve(std::str::from_utf8(&name).ok()?)
    } else {
        None
    };
    let mut out = query[..end].to_vec();
    out[3] = 0; // never assert authenticated DNS data
    out[2] |= 0x84; // authoritative response, preserve recursion desired only
    if address.is_none() {
        out[3] = 3; // same NXDOMAIN for hidden and unknown names
    } else if u16::from_be_bytes([hi, lo]) == 1 {
        out[7] = 1;
        // Pointer to question, IN A, TTL zero, four bytes of address.
        out.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
        out.extend_from_slice(&address?.octets());
    }
    if !extra.is_empty() {
        out.extend_from_slice(&[0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0]);
    }
    Some(out)
}
