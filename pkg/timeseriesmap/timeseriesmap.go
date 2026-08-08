package timeseriesmap

import (
	"iter"
	"sort"
	"sync"
	"time"
)

// item represents a single data entry.
type item[ID comparable, DATA any] struct {
	data      DATA
	id        ID
	timestamp time.Time
}

func (i item[ID, DATA]) Get() DATA {
	return i.data
}

// Map holds the data structure.
type Map[ID comparable, DATA any] struct {
	mu sync.RWMutex
	// items allows O(1) retrieval by ID
	items map[ID]*item[ID, DATA]
	// sortedItems keeps items ordered by Timestamp
	sortedItems []*item[ID, DATA]
}

func New[ID comparable, DATA any]() *Map[ID, DATA] {
	return &Map[ID, DATA]{
		items:       make(map[ID]*item[ID, DATA]),
		sortedItems: make([]*item[ID, DATA], 0),
	}
}

// Insert adds a new item or updates an existing one, maintaining timestamp order.
func (s *Map[ID, DATA]) Insert(id ID, timestamp time.Time, data DATA) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// If the item already exists, we must remove its old version from the sorted slice
	if existing, exists := s.items[id]; exists {
		s.removeFromSorted(existing)
	}

	newItem := &item[ID, DATA]{
		id:        id,
		timestamp: timestamp,
		data:      data,
	}

	s.items[id] = newItem

	insertIdx := sort.Search(len(s.sortedItems), func(i int) bool {
		return s.sortedItems[i].timestamp.After(timestamp) || s.sortedItems[i].timestamp.Equal(timestamp)
	})

	s.sortedItems = append(s.sortedItems, nil)
	copy(s.sortedItems[insertIdx+1:], s.sortedItems[insertIdx:])
	s.sortedItems[insertIdx] = newItem
}

// Iter returns all ordered by timestamp.
func (s *Map[ID, DATA]) Iter() iter.Seq2[ID, DATA] {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return func(yield func(ID, DATA) bool) {
		for _, item := range s.sortedItems {
			if item == nil {
				continue
			}
			if !yield(item.id, item.data) {
				return
			}
		}
	}
}

// removeFromSorted is a helper to remove an item from the sorted slice (called during lock).
func (s *Map[ID, DATA]) removeFromSorted(item *item[ID, DATA]) {
	// Binary search to find the start of items with the same timestamp
	idx := sort.Search(len(s.sortedItems), func(i int) bool {
		return s.sortedItems[i].timestamp.After(item.timestamp) || s.sortedItems[i].timestamp.Equal(item.timestamp)
	})

	// Scan through items with matching timestamps to find the exact ID
	for i := idx; i < len(s.sortedItems) && s.sortedItems[i].timestamp.Equal(item.timestamp); i++ {
		if s.sortedItems[i].id == item.id {
			// Remove from slice
			s.sortedItems = append(s.sortedItems[:i], s.sortedItems[i+1:]...)
			return
		}
	}
}
