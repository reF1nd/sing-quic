module github.com/sagernet/sing-quic

go 1.26.0

require (
	github.com/gofrs/uuid/v5 v5.5.1
	github.com/sagernet/quic-go v0.66.0-sing-box-mod.1.0.20261130042949-65dfae751cb1
	github.com/sagernet/sing v0.9.7-0.20261228055619-d56611d3a94d
	golang.org/x/crypto v0.54.0
	golang.org/x/exp v0.0.0-20250911091902-df9299821621
	golang.org/x/sync v0.22.0
)

replace (
	github.com/sagernet/quic-go => github.com/reF1nd/quic-go v0.66.0-sing-box-mod.1.0.20261228161514-c46356288b63
	github.com/sagernet/sing => github.com/reF1nd/sing v0.9.7-0.20261231121115-0378b1e5d520
)

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/klauspost/compress v1.17.9 // indirect
	github.com/metacubex/utls v1.9.0-alpha.1 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
)
