package server

import (
	"strings"
	"testing"
)

// TestQRMatrixMathematicalRoundTrip verifies ISO/IEC 18004 structural patterns,
// BCH format bits, unmasking, zigzag codeword extraction, Reed-Solomon syndromes
// in GF(2^8), and Byte-mode decoding back to the exact input URL.
func TestQRMatrixMathematicalRoundTrip(t *testing.T) {
	inputs := []string{
		"http://192.168.1.1",
		"http://192.168.100.12:8787/?pair=0123456789abcdef0123456789abcdef",
		"WIFI-POWER-TEST-1234567890",
	}

	for _, input := range inputs {
		mat, sp, mask, err := GenerateQRMatrix(input)
		if err != nil {
			t.Fatalf("GenerateQRMatrix(%q) failed: %v", input, err)
		}
		n := sp.size
		if len(mat) != n || len(mat[0]) != n {
			t.Fatalf("invalid matrix dimensions %dx%d, want %d", len(mat), len(mat[0]), n)
		}

		// 1. Verify dark module at (8, n-8).
		if !mat[n-8][8] {
			t.Fatalf("dark module missing at (8, %d)", n-8)
		}

		// 2. Verify finder centers are dark and corners match ISO pattern.
		for _, origin := range [][2]int{{0, 0}, {n - 7, 0}, {0, n - 7}} {
			ox, oy := origin[0], origin[1]
			if !mat[oy][ox] || !mat[oy+3][ox+3] || mat[oy+1][ox+1] {
				t.Fatalf("finder pattern malformed at (%d,%d)", ox, oy)
			}
		}

		// 3. Verify timing patterns alternate strictly.
		for i := 8; i < n-8; i++ {
			want := i%2 == 0
			if mat[6][i] != want || mat[i][6] != want {
				t.Fatalf("timing pattern broken at index %d", i)
			}
		}

		// 4. Verify format info matches both copies and decodes ECC M + mask.
		wantFmt := qrFormatBits(mask)
		topLeftCoords := [15][2]int{
			{0, 8}, {1, 8}, {2, 8}, {3, 8}, {4, 8}, {5, 8}, {7, 8}, {8, 8},
			{8, 7}, {8, 5}, {8, 4}, {8, 3}, {8, 2}, {8, 1}, {8, 0},
		}
		secondaryCoords := [15][2]int{
			{8, n - 1}, {8, n - 2}, {8, n - 3}, {8, n - 4}, {8, n - 5}, {8, n - 6}, {8, n - 7},
			{n - 8, 8}, {n - 7, 8}, {n - 6, 8}, {n - 5, 8}, {n - 4, 8}, {n - 3, 8}, {n - 2, 8}, {n - 1, 8},
		}
		var fmt1, fmt2 uint16
		for i := 0; i < 15; i++ {
			if mat[topLeftCoords[i][1]][topLeftCoords[i][0]] {
				fmt1 |= 1 << (14 - i)
			}
			if mat[secondaryCoords[i][1]][secondaryCoords[i][0]] {
				fmt2 |= 1 << (14 - i)
			}
		}
		if fmt1 != wantFmt || fmt2 != wantFmt {
			t.Fatalf("format bits mismatch: got %015b / %015b, want %015b", fmt1, fmt2, wantFmt)
		}

		// 5. Unmask and extract interleaved codewords via zigzag.
		_, isFunc := buildFunctionMatrix(sp)
		totalCW := sp.dataBytes + sp.blocks*sp.ecPerBlock
		bits := make([]bool, 0, totalCW*8)
		upward := true
		for right := n - 1; right >= 1; right -= 2 {
			if right == 6 {
				right--
			}
			for step := 0; step < n; step++ {
				y := step
				if upward {
					y = n - 1 - step
				}
				for dx := 0; dx < 2; dx++ {
					x := right - dx
					if isFunc[y][x] {
						continue
					}
					v := mat[y][x]
					if maskBit(mask, x, y) {
						v = !v
					}
					bits = append(bits, v)
				}
			}
			upward = !upward
		}
		if len(bits) < totalCW*8 {
			t.Fatalf("extracted only %d bits, need %d", len(bits), totalCW*8)
		}

		stream := make([]byte, totalCW)
		for i := 0; i < totalCW; i++ {
			var b byte
			for j := 0; j < 8; j++ {
				b <<= 1
				if bits[i*8+j] {
					b |= 1
				}
			}
			stream[i] = b
		}

		// 6. De-interleave blocks and verify EVERY Reed-Solomon syndrome == 0.
		dataBlocks := make([][]byte, sp.blocks)
		eccBlocks := make([][]byte, sp.blocks)
		for b := 0; b < sp.blocks; b++ {
			dataBlocks[b] = make([]byte, sp.blockData)
			eccBlocks[b] = make([]byte, sp.ecPerBlock)
		}
		idx := 0
		for i := 0; i < sp.blockData; i++ {
			for b := 0; b < sp.blocks; b++ {
				dataBlocks[b][i] = stream[idx]
				idx++
			}
		}
		for i := 0; i < sp.ecPerBlock; i++ {
			for b := 0; b < sp.blocks; b++ {
				eccBlocks[b][i] = stream[idx]
				idx++
			}
		}

		var rawData []byte
		for b := 0; b < sp.blocks; b++ {
			codeword := append(append([]byte{}, dataBlocks[b]...), eccBlocks[b]...)
			for s := 0; s < sp.ecPerBlock; s++ {
				root := gfExp[s]
				var synd byte
				for _, coef := range codeword {
					synd = gfMul(synd, root) ^ coef
				}
				if synd != 0 {
					t.Fatalf("V%d block %d RS syndrome S_%d = %d (want 0)", sp.version, b, s, synd)
				}
			}
			rawData = append(rawData, dataBlocks[b]...)
		}

		// 7. Decode Byte-mode bitstream back to exact string.
		readBits := func(offset, count int) int {
			val := 0
			for i := 0; i < count; i++ {
				bitPos := offset + i
				val <<= 1
				if ((rawData[bitPos/8] >> (7 - (bitPos % 8))) & 1) == 1 {
					val |= 1
				}
			}
			return val
		}
		mode := readBits(0, 4)
		if mode != 0b0100 {
			t.Fatalf("expected Byte mode 0100, got %04b", mode)
		}
		length := readBits(4, 8)
		if length != len(input) {
			t.Fatalf("decoded length %d, want %d", length, len(input))
		}
		decoded := make([]byte, length)
		for i := 0; i < length; i++ {
			decoded[i] = byte(readBits(12+i*8, 8))
		}
		if string(decoded) != input {
			t.Fatalf("decoded QR %q != input %q", string(decoded), input)
		}

		// 8. Check SVG wrapper contains crisp modules.
		svg, err := GenerateQRSVG(input)
		if err != nil || !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") {
			t.Fatalf("invalid SVG output: err=%v len=%d", err, len(svg))
		}
	}
}
