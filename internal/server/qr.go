package server

import (
	"fmt"
	"strings"
)

// qrSpec defines ISO/IEC 18004 parameters for ECC Level M (Versions 1..6).
type qrSpec struct {
	version    int
	size       int
	dataBytes  int // total data codewords across all blocks
	ecPerBlock int
	blocks     int
	blockData  int // data codewords per block (all blocks equal for V1-V6 M)
	align      []int
}

var qrSpecsM = []qrSpec{
	{version: 1, size: 21, dataBytes: 16, ecPerBlock: 10, blocks: 1, blockData: 16, align: nil},
	{version: 2, size: 25, dataBytes: 28, ecPerBlock: 16, blocks: 1, blockData: 28, align: []int{6, 18}},
	{version: 3, size: 29, dataBytes: 44, ecPerBlock: 26, blocks: 1, blockData: 44, align: []int{6, 22}},
	{version: 4, size: 33, dataBytes: 64, ecPerBlock: 18, blocks: 2, blockData: 32, align: []int{6, 26}},
	{version: 5, size: 37, dataBytes: 86, ecPerBlock: 24, blocks: 2, blockData: 43, align: []int{6, 30}},
	{version: 6, size: 41, dataBytes: 108, ecPerBlock: 16, blocks: 4, blockData: 27, align: []int{6, 34}},
}

// GF(2^8) tables for primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
var (
	gfExp [512]byte
	gfLog [256]int
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = i
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[gfLog[a]+gfLog[b]]
}

func rsGeneratorPoly(degree int) []byte {
	g := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(g)+1)
		root := gfExp[i]
		for j, coef := range g {
			next[j] ^= coef
			next[j+1] ^= gfMul(coef, root)
		}
		g = next
	}
	return g
}

func rsComputeECC(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if factor != 0 {
			for j := 0; j < ecLen; j++ {
				rem[j] ^= gfMul(gen[j+1], factor)
			}
		}
	}
	return rem
}

// qrFormatBits computes the 15-bit BCH-encoded format string for ECC Level M (0b00)
// and mask pattern (0..7).
func qrFormatBits(mask int) uint16 {
	data := uint16((0b00 << 3) | (mask & 0x7)) // ECC M = 00
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if (rem & (1 << i)) != 0 {
			rem ^= 0x537 << (i - 10)
		}
	}
	return ((data << 10) | rem) ^ 0x5412
}

// GenerateQRMatrix encodes text as an ISO/IEC 18004 Byte-mode QR matrix (ECC M, V1..V6).
func GenerateQRMatrix(text string) ([][]bool, qrSpec, int, error) {
	payload := []byte(text)
	var chosen qrSpec
	found := false
	for _, sp := range qrSpecsM {
		// 4 bits mode + 8 bits len + 8*N data bits <= sp.dataBytes*8
		if 12+len(payload)*8 <= sp.dataBytes*8 {
			chosen = sp
			found = true
			break
		}
	}
	if !found {
		return nil, qrSpec{}, 0, fmt.Errorf("texto demasiado largo para QR V6-M (%d bytes, máx 106)", len(payload))
	}

	codewords := encodeByteCodewords(payload, chosen)
	interleaved := buildInterleavedStream(codewords, chosen)

	base, isFunc := buildFunctionMatrix(chosen)
	placeDataBits(base, isFunc, interleaved)

	bestMask := 0
	bestPenalty := 1 << 30
	var bestMatrix [][]bool
	for mask := 0; mask < 8; mask++ {
		cand := cloneMatrix(base)
		applyMask(cand, isFunc, mask)
		writeFormatInfo(cand, qrFormatBits(mask))
		p := scorePenalty(cand)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestMatrix = cand
		}
	}
	return bestMatrix, chosen, bestMask, nil
}

// GenerateQRSVG renders text as a crisp self-contained SVG QR code.
func GenerateQRSVG(text string) (string, error) {
	mat, sp, _, err := GenerateQRMatrix(text)
	if err != nil {
		return "", err
	}
	quiet := 4
	total := sp.size + quiet*2
	var b strings.Builder
	b.Grow(total * total * 2)
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="240" height="240" role="img" aria-label="Código QR de vinculación">`, total, total)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`, total, total)
	b.WriteString(`<path fill="#111827" d="`)
	for y := 0; y < sp.size; y++ {
		for x := 0; x < sp.size; x++ {
			if mat[y][x] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

func encodeByteCodewords(payload []byte, sp qrSpec) []byte {
	var bits []bool
	appendBits := func(val uint32, count int) {
		for i := count - 1; i >= 0; i-- {
			bits = append(bits, ((val>>i)&1) == 1)
		}
	}
	// Mode indicator: Byte = 0100
	appendBits(0b0100, 4)
	// Character count (8 bits for versions 1..9)
	appendBits(uint32(len(payload)), 8)
	for _, c := range payload {
		appendBits(uint32(c), 8)
	}
	// Terminator up to 4 zero bits
	totalBits := sp.dataBytes * 8
	for i := 0; i < 4 && len(bits) < totalBits; i++ {
		bits = append(bits, false)
	}
	// Pad to byte boundary
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	out := make([]byte, 0, sp.dataBytes)
	for i := 0; i < len(bits); i += 8 {
		var v byte
		for j := 0; j < 8; j++ {
			v <<= 1
			if bits[i+j] {
				v |= 1
			}
		}
		out = append(out, v)
	}
	pads := []byte{0xEC, 0x11}
	for i := 0; len(out) < sp.dataBytes; i++ {
		out = append(out, pads[i%2])
	}
	return out
}

func buildInterleavedStream(data []byte, sp qrSpec) []byte {
	dataBlocks := make([][]byte, sp.blocks)
	eccBlocks := make([][]byte, sp.blocks)
	for b := 0; b < sp.blocks; b++ {
		start := b * sp.blockData
		blk := make([]byte, sp.blockData)
		copy(blk, data[start:start+sp.blockData])
		dataBlocks[b] = blk
		eccBlocks[b] = rsComputeECC(blk, sp.ecPerBlock)
	}
	stream := make([]byte, 0, sp.dataBytes+sp.blocks*sp.ecPerBlock)
	for i := 0; i < sp.blockData; i++ {
		for b := 0; b < sp.blocks; b++ {
			stream = append(stream, dataBlocks[b][i])
		}
	}
	for i := 0; i < sp.ecPerBlock; i++ {
		for b := 0; b < sp.blocks; b++ {
			stream = append(stream, eccBlocks[b][i])
		}
	}
	return stream
}

func buildFunctionMatrix(sp qrSpec) (mat [][]bool, isFunc [][]bool) {
	n := sp.size
	mat = make([][]bool, n)
	isFunc = make([][]bool, n)
	for i := 0; i < n; i++ {
		mat[i] = make([]bool, n)
		isFunc[i] = make([]bool, n)
	}
	setFunc := func(x, y int, dark bool) {
		if x < 0 || y < 0 || x >= n || y >= n {
			return
		}
		mat[y][x] = dark
		isFunc[y][x] = true
	}

	// Finder patterns + separators
	drawFinder := func(ox, oy int) {
		for dy := -1; dy <= 7; dy++ {
			for dx := -1; dx <= 7; dx++ {
				x, y := ox+dx, oy+dy
				if x < 0 || y < 0 || x >= n || y >= n {
					continue
				}
				inBorder := dx == -1 || dx == 7 || dy == -1 || dy == 7
				outer := dx == 0 || dx == 6 || dy == 0 || dy == 6
				inner := dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4
				setFunc(x, y, !inBorder && (outer || inner))
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(n-7, 0)
	drawFinder(0, n-7)

	// Alignment patterns (skip corners overlapping finder patterns)
	for _, ay := range sp.align {
		for _, ax := range sp.align {
			if (ax == 6 && ay == 6) || (ax == 6 && ay == sp.align[len(sp.align)-1]) || (ay == 6 && ax == sp.align[len(sp.align)-1]) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dist := max(abs(dx), abs(dy))
					setFunc(ax+dx, ay+dy, dist != 1)
				}
			}
		}
	}

	// Timing patterns
	for i := 8; i < n-8; i++ {
		if !isFunc[6][i] {
			setFunc(i, 6, i%2 == 0)
		}
		if !isFunc[i][6] {
			setFunc(6, i, i%2 == 0)
		}
	}

	// Dark module
	setFunc(8, n-8, true)

	// Reserve format information slots
	for i := 0; i <= 8; i++ {
		if !isFunc[8][i] {
			isFunc[8][i] = true
		}
		if !isFunc[i][8] {
			isFunc[i][8] = true
		}
	}
	for i := n - 8; i < n; i++ {
		isFunc[8][i] = true
	}
	for i := n - 7; i < n; i++ {
		isFunc[i][8] = true
	}
	return mat, isFunc
}

func placeDataBits(mat, isFunc [][]bool, stream []byte) {
	n := len(mat)
	bitIdx := 0
	totalBits := len(stream) * 8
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
				if bitIdx < totalBits {
					mat[y][x] = ((stream[bitIdx/8] >> (7 - (bitIdx % 8))) & 1) == 1
					bitIdx++
				} else {
					mat[y][x] = false
				}
			}
		}
		upward = !upward
	}
}

func maskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (y+x)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (y+x)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (y*x)%2+(y*x)%3 == 0
	case 6:
		return ((y*x)%2+(y*x)%3)%2 == 0
	case 7:
		return ((y+x)%2+(y*x)%3)%2 == 0
	default:
		return false
	}
}

func applyMask(mat, isFunc [][]bool, mask int) {
	n := len(mat)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if !isFunc[y][x] && maskBit(mask, x, y) {
				mat[y][x] = !mat[y][x]
			}
		}
	}
}

// writeFormatInfo writes the 15-bit format string according to ISO/IEC 18004 Figure 25.
// Bit 14 (MSB) sits at (0,8) and (8, n-1); bit 0 (LSB) sits at (8,0) and (n-1, 8).
func writeFormatInfo(mat [][]bool, bits uint16) {
	n := len(mat)
	// First copy: around top-left finder
	// (x, y) order from bit 14 down to bit 0:
	topLeftCoords := [15][2]int{
		{0, 8}, {1, 8}, {2, 8}, {3, 8}, {4, 8}, {5, 8}, {7, 8}, {8, 8},
		{8, 7}, {8, 5}, {8, 4}, {8, 3}, {8, 2}, {8, 1}, {8, 0},
	}
	// Second copy: bottom-left vertical (bits 14..8) + top-right horizontal (bits 7..0)
	secondaryCoords := [15][2]int{
		{8, n - 1}, {8, n - 2}, {8, n - 3}, {8, n - 4}, {8, n - 5}, {8, n - 6}, {8, n - 7},
		{n - 8, 8}, {n - 7, 8}, {n - 6, 8}, {n - 5, 8}, {n - 4, 8}, {n - 3, 8}, {n - 2, 8}, {n - 1, 8},
	}
	for i := 0; i < 15; i++ {
		dark := ((bits >> (14 - i)) & 1) == 1
		mat[topLeftCoords[i][1]][topLeftCoords[i][0]] = dark
		mat[secondaryCoords[i][1]][secondaryCoords[i][0]] = dark
	}
}

func cloneMatrix(src [][]bool) [][]bool {
	dst := make([][]bool, len(src))
	for i := range src {
		dst[i] = make([]bool, len(src[i]))
		copy(dst[i], src[i])
	}
	return dst
}

func scorePenalty(mat [][]bool) int {
	n := len(mat)
	penalty := 0
	// Rule 1: runs of 5+ same color in rows and columns.
	for y := 0; y < n; y++ {
		runLen := 1
		for x := 1; x < n; x++ {
			if mat[y][x] == mat[y][x-1] {
				runLen++
			} else {
				if runLen >= 5 {
					penalty += 3 + (runLen - 5)
				}
				runLen = 1
			}
		}
		if runLen >= 5 {
			penalty += 3 + (runLen - 5)
		}
	}
	for x := 0; x < n; x++ {
		runLen := 1
		for y := 1; y < n; y++ {
			if mat[y][x] == mat[y-1][x] {
				runLen++
			} else {
				if runLen >= 5 {
					penalty += 3 + (runLen - 5)
				}
				runLen = 1
			}
		}
		if runLen >= 5 {
			penalty += 3 + (runLen - 5)
		}
	}
	// Rule 2: 2x2 blocks of same color.
	for y := 0; y < n-1; y++ {
		for x := 0; x < n-1; x++ {
			c := mat[y][x]
			if mat[y][x+1] == c && mat[y+1][x] == c && mat[y+1][x+1] == c {
				penalty += 3
			}
		}
	}
	// Rule 4: dark ratio deviation from 50%.
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if mat[y][x] {
				dark++
			}
		}
	}
	percent := dark * 100 / (n * n)
	diff := abs(percent - 50)
	penalty += (diff / 5) * 10
	return penalty
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
