//Panasonic custom encryption based on MT19937 random number genrerator.

fn build_mt_stream(max_size: usize, key: &[u8]) -> Vec<u32> {
    //build array of u32 from key
    let init_key: Vec<u32> = key.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let key_len = init_key.len();

    let mut mt = [0u32; 624];
    mt[0] = 19650218;   //what do these numbers even mean
    for i in 1..624 {
        mt[i] = 1812433253u32.wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_add(i as u32);
    }

    //first mix loop
    let (mut i, mut j) = (1, 0);
    for _ in 0..624.max(key_len) {
        let prev = mt[i - 1] ^ (mt[i - 1] >> 30);
        mt[i] = (mt[i] ^ prev.wrapping_mul(1664525)).wrapping_add(init_key[j]).wrapping_add(j as u32);
        i += 1;
        j += 1;
        if i >= 624 {
            mt[0] = mt[624 - 1];
            i = 1;
        }
        if j >= key_len {
            j = 0;
        }
    }

    // second mix loop
    for _ in 0..624 - 1 {
        let prev = mt[i - 1] ^ (mt[i - 1] >> 30);
        mt[i] = (mt[i] ^ prev.wrapping_mul(1566083941)).wrapping_sub(i as u32);
        i += 1;
        if i >= 624 {
            mt[0] = mt[624 - 1];
            i = 1;
        }
    }
    mt[0] = 0x80000000;

    //mt19937's  twist
    for idx in 0..624 {
        let y = (mt[idx] & 0x80000000) | (mt[(idx + 1) % 624] & 0x7FFFFFFF);
        mt[idx] = mt[(idx + 397) % 624] ^ (y >> 1) ^ if y & 1 != 0 { 0x9908B0DF } else { 0 };
    }

    //make the final stream
    let mut w = Vec::with_capacity(max_size.max(624));
    w.extend_from_slice(&mt);
    for m in 624..max_size {
        let y = (w[m - 624] & 0x80000000) | (w[m - 624 + 1] & 0x7FFFFFFF);
        let v = w[m - 227] ^ (y >> 1) ^ if y & 1 != 0 { 0x9908B0DF } else { 0 };
        w.push(v);
    }

    w
}

pub fn decrypt_mt19937(data: &[u8], key: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    let n_words = out.len() / 4;

    //idx advances by 1 or 2 per word, so 2*n+ 1 wont run out
    let w = build_mt_stream(n_words * 2 + 1, &key);

    let mut idx = 0;
    for chunk in out.chunks_exact_mut(4) {
        let c = u32::from_le_bytes(chunk.try_into().unwrap());
        let mut y = w[idx];
        //temper
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C5680;
        y ^= (y << 15) & 0xEFC60000;
        y ^= y >> 18;
        let p = c ^ y;
        chunk.copy_from_slice(&p.to_le_bytes());
        idx += 1 + (p.count_ones() & 1) as usize;   //extra advance based on bit count
    }
    return out;
}